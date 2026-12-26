"""Integration (owner-run): the console's read routes and its review pages, against PostgreSQL
and over TCP (TASK-043; ADR-004 §5, §8; Amendment 1 DR-08; Amendment 5).

- scope: another tenant and an unpermitted tool see nothing, in every route;
- the queue's order, its cursor and what it leaves out;
- the two parts of the cumulative amount add up to T4's own number, on the scenarios where
  the two could differ;
- a missing fact is `null` with its reason;
- a read opens no write.
"""

import json
import re
import uuid
from collections.abc import Iterator
from dataclasses import replace
from typing import Any

import pytest
from sqlalchemy import Connection, Engine, event, text
from sqlalchemy.exc import DBAPIError

from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.revocation import RevocationReason
from agentguard.persistence.actions import StoredAction
from agentguard.persistence.console_reads import EngineConsoleReadStore
from agentguard.persistence.cumulative import cumulative_before_t4, cumulative_parts
from tests.integration.console_support import Browser, Person, Reply, Stack, request, serving_stack
from tests.integration.revocation_support import (
    approval_of,
    approve,
    as_admin,
    audit_count,
    enable_pause_points,
    executing,
    issue,
    move_approval_deadline_into_the_past,
    move_grant_expiry,
    pending_approval,
    reject,
    revoke_policy_now,
    submit,
    t4,
    unknown,
)
from tests.integration.services import Tenant, make_reviewer, make_tenant

pytestmark = pytest.mark.integration

PREFIX = "/internal/v1/console"
READ_ONLY_SQL_TRANSACTION = "25006"
TOTAL = 100_000
HOSTILE = "<script>alert(1)</script>\"'&{{ 7*7 }}"
# The whole tag of the console's one script (TASK-044): its own file, and nothing inside.
THE_SCRIPT = re.compile(r'<script src="/static/[0-9a-f]{16}/console\.js" defer></script>')


def _decision_links(page: Reply) -> list[str]:
    """Where the page's links to a confirmation page lead, for any approval."""
    return re.findall(r'href="([^"]*/approvals/[^"/]+/(?:approve|reject))"', page.text)


@pytest.fixture(autouse=True)
def _hooks(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    yield from enable_pause_points(monkeypatch)


@pytest.fixture
def tenant(module_engine: Engine, first_seed_counts: dict[str, int]) -> Tenant:
    as_admin(module_engine, "DELETE FROM console.sign_in_throttle")
    return make_tenant(module_engine, total_minor=TOTAL)


@pytest.fixture
def stack(tenant: Tenant, console_engine: Engine, gateway_engine: Engine) -> Iterator[Stack]:
    with serving_stack(console_engine, gateway_engine) as running:
        yield running


@pytest.fixture
def alice(module_engine: Engine, tenant: Tenant) -> Person:
    return Person(module_engine, tenant)


def _signed_in(stack: Stack, person: Person) -> Browser:
    browser = Browser(stack)
    assert browser.sign_in(person.login, person.password).status == 303
    return browser


class Reader:
    """The console's calls for one signed-in person, without its pages."""

    def __init__(self, stack: Stack, person: Person) -> None:
        self.stack = stack
        self.browser = _signed_in(stack, person)

    def ask(self, path: str) -> Reply:
        token = self.browser.cookie
        assert token is not None
        headers = {
            "Authorization": f"Bearer {self.stack.service_token}",
            "X-Console-Session": token,
        }
        return request(self.stack.gateway, "GET", f"{PREFIX}{path}", headers)

    def json(self, path: str) -> dict[str, Any]:
        answer = self.ask(path)
        assert answer.status == 200, answer.text
        body: dict[str, Any] = json.loads(answer.body)
        return body

    def queue(self, query: str = "") -> list[str]:
        return [item["approval_id"] for item in self.json(f"/approvals{query}")["items"]]

    def counts(self) -> dict[str, Any]:
        body = self.json("/overview")
        del body["observed_at"]
        return body


@pytest.fixture
def reader(stack: Stack, alice: Person) -> Reader:
    return Reader(stack, alice)


def _another_order(admin: Engine, tenant: Tenant) -> Tenant:
    """The same tenant, with another order of the same customer."""
    order_id = uuid.uuid4()
    as_admin(
        admin,
        "INSERT INTO orders (id, tenant_id, customer_id, total_minor, currency) "
        "SELECT :new, tenant_id, customer_id, total_minor, currency FROM orders WHERE id = :o",
        new=order_id,
        o=tenant.order_id,
    )
    return replace(tenant, order_id=order_id)


def _unguarded(admin: Engine, table: str, statement: str, **params: Any) -> None:
    """One committed change outside the protocol (superuser, guard trigger off for it)."""
    assert table in ("action_requests", "approvals")
    as_admin(
        admin,
        f"ALTER TABLE {table} DISABLE TRIGGER trg_{table}_guard",
        statement,
        f"ALTER TABLE {table} ENABLE TRIGGER trg_{table}_guard",
        **params,
    )


def _approval(admin: Engine, action: StoredAction) -> str:
    return str(approval_of(admin, action.id)[0])


def _pay(gateway: Engine, executor: Engine, tenant: Tenant, action: StoredAction) -> None:
    assert t4(executor, issue(gateway, tenant, action)).state is ActionState.SUCCEEDED


# --- scope --------------------------------------------------------------------------------


def test_another_tenant_sees_nothing_and_moves_nothing(
    stack: Stack,
    reader: Reader,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
) -> None:
    mine = _approval(module_engine, pending_approval(gateway_engine, tenant))
    before = reader.counts()
    assert before == {"pending": 1, "decided_last_24h": {}, "needs_operator": 0}

    other = make_tenant(module_engine, total_minor=TOTAL)
    bob = Person(module_engine, other)
    theirs = _approval(module_engine, pending_approval(gateway_engine, other))
    decided = pending_approval(gateway_engine, _another_order(module_engine, other))
    reject(gateway_engine, bob.reviewer, uuid.UUID(_approval(module_engine, decided)))
    unknown(gateway_engine, executor_engine, _another_order(module_engine, other))

    assert reader.counts() == before and reader.queue() == [mine]
    bobs = Reader(stack, bob)
    assert bobs.queue() == [theirs]
    assert bobs.counts() == {
        "pending": 1,
        "decided_last_24h": {"REJECTED": 1},
        "needs_operator": 1,
    }
    nobodys = [reader.ask(f"/approvals/{value}") for value in (theirs, uuid.uuid4(), "1")]
    assert {answer.status for answer in nobodys} == {404}
    assert len({answer.body for answer in nobodys}) == 1


def test_a_tool_the_reviewer_may_not_decide_on_is_not_there(
    stack: Stack,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
) -> None:
    approval = _approval(module_engine, pending_approval(gateway_engine, tenant))
    unknown(gateway_engine, executor_engine, _another_order(module_engine, tenant))
    person = Person(module_engine, tenant)
    reader = Reader(stack, person)
    assert reader.queue() == [approval] and reader.counts()["needs_operator"] == 1
    as_admin(
        module_engine,
        "DELETE FROM reviewer_tool_permissions WHERE reviewer_id = :r",
        r=person.reviewer.principal_id,
    )
    assert reader.queue() == []
    assert reader.counts() == {"pending": 0, "decided_last_24h": {}, "needs_operator": 0}
    hidden, nobodys = (reader.ask(f"/approvals/{value}") for value in (approval, str(uuid.uuid4())))
    assert (hidden.status, hidden.body) == (404, nobodys.body)


def test_another_tenants_cursor_is_no_cursor(
    stack: Stack,
    reader: Reader,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
) -> None:
    for order in (tenant, _another_order(module_engine, tenant)):
        pending_approval(gateway_engine, order)
    cursor = reader.json("/approvals?limit=1")["next_cursor"]
    assert len(reader.queue(f"?limit=1&after={cursor}")) == 1
    bob = Reader(stack, Person(module_engine, make_tenant(module_engine)))
    answer = bob.ask(f"/approvals?after={cursor}")
    assert answer.status == 400 and json.loads(answer.body)["code"] == "INVALID_CURSOR"


def test_a_temporary_passwords_session_reads_nothing(
    stack: Stack, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    approval = _approval(module_engine, pending_approval(gateway_engine, tenant))
    newcomer = Reader(stack, Person(module_engine, tenant, temporary=True))
    for path in ("/overview", "/approvals", f"/approvals/{approval}"):
        answer = newcomer.ask(path)
        assert (answer.status, json.loads(answer.body)["code"]) == (401, "SESSION_INVALID")
    for page in ("", "approvals", f"approvals/{approval}"):
        assert newcomer.browser.get(page).location == "/es/password"


# --- the queue ----------------------------------------------------------------------------


def test_the_queue_is_by_expiry_and_its_pages_are_stable(
    reader: Reader,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
) -> None:
    """Five approvals, created in the opposite order of their expiry, two of them at the same
    instant. One is decided while the pages are read: the one the cursor points at."""
    made = [
        uuid.UUID(_approval(module_engine, pending_approval(gateway_engine, order)))
        for order in [tenant, *(_another_order(module_engine, tenant) for _ in range(4))]
    ]
    minutes = dict(zip(made, (9, 7, 7, 5, 3), strict=True))
    for approval, left in minutes.items():
        _unguarded(
            module_engine,
            "approvals",
            "UPDATE approvals SET expires_at = date_trunc('minute', now()) "
            "+ make_interval(mins => :m) WHERE id = :a",
            m=left,
            a=approval,
        )
    expected = [str(a) for a in sorted(made, key=lambda a: (minutes[a], a))]
    assert reader.queue() == expected

    first = reader.json("/approvals?limit=2")
    assert [item["approval_id"] for item in first["items"]] == expected[:2]
    outcome = reject(gateway_engine, alice.reviewer, uuid.UUID(expected[1]))
    assert outcome is not None and outcome.approval_status is ApprovalStatus.REJECTED
    second = reader.json(f"/approvals?limit=2&after={first['next_cursor']}")
    assert [item["approval_id"] for item in second["items"]] == expected[2:4]
    last = reader.json(f"/approvals?limit=2&after={second['next_cursor']}")
    assert [item["approval_id"] for item in last["items"]] == expected[4:]
    assert last["next_cursor"] is None


def test_an_elapsed_approval_leaves_the_queue_and_can_still_be_read(
    reader: Reader, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    action = pending_approval(gateway_engine, tenant)
    approval = _approval(module_engine, action)
    assert reader.queue() == [approval]
    move_approval_deadline_into_the_past(module_engine, action.id)
    assert reader.queue() == [] and reader.counts()["pending"] == 0
    body = reader.json(f"/approvals/{approval}")
    assert (body["approval_status"], body["request_state"]) == ("PENDING", "PENDING_APPROVAL")
    assert body["expires_at"] < body["observed_at"]
    page = reader.browser.get(f"approvals/{approval}")
    assert page.status == 200 and _decision_links(page) == []  # nothing left to decide
    assert "no se ha movido dinero" in page.text


def test_what_needs_an_operator_is_what_the_reconciler_would_look_at(
    reader: Reader,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
) -> None:
    unknown(gateway_engine, executor_engine, tenant)
    assert reader.counts()["needs_operator"] == 1
    _action, grant_id = executing(gateway_engine, _another_order(module_engine, tenant))
    assert reader.counts()["needs_operator"] == 1  # its grant is still good
    move_grant_expiry(module_engine, grant_id, -30)
    assert reader.counts()["needs_operator"] == 1  # inside the grace of 60 s
    move_grant_expiry(module_engine, grant_id, -90)
    assert reader.counts()["needs_operator"] == 2


# --- one approval -------------------------------------------------------------------------


def test_everything_the_decision_screen_needs(
    reader: Reader, alice: Person, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    action = pending_approval(gateway_engine, tenant)
    body = reader.json(f"/approvals/{_approval(module_engine, action)}")
    with module_engine.connect() as connection:
        row = connection.execute(
            text(
                "SELECT r.args_fingerprint, v.sha256 FROM action_requests r "
                "JOIN policy_versions v ON v.id = r.policy_version_id WHERE r.id = :r"
            ),
            {"r": action.id},
        ).one()
    assert (body["request_id"], body["args_fingerprint"]) == (str(action.id), row.args_fingerprint)
    assert body["action"] == {
        "order_id": str(tenant.order_id),
        "order_label": str(tenant.order_id)[:8],
        "amount_minor": 6000,
        "currency": "EUR",
    }
    assert body["customer"] == {"name": "c", "in_agent_scope": True}
    assert body["order"] == {"total_minor": TOTAL, "refunded_minor": 0, "currency": "EUR"}
    assert body["policy"] == {
        "version": 1,
        "rule_id": "refund-require-approval",
        "status": "published",
        "sha256": row.sha256,
    }
    assert body["scale"] == {
        "currency": "EUR",
        "automatic_limit_minor": 5000,
        "approval_limit_minor": 20000,
    }
    assert body["cumulative"]["at_request"]["amount_minor"] == 6000
    assert [item["event"] for item in body["events"]] == [
        "action.requested",
        "action.approval_requested",
    ]
    assert body["decided"] is None and body["missing"] == {}

    approval = uuid.UUID(body["approval_id"])
    other = make_reviewer(module_engine, tenant, f"reviewer-{uuid.uuid4().hex[:8]}")
    outcome = approve(gateway_engine, other, approval)
    assert outcome is not None and outcome.approval_status is ApprovalStatus.APPROVED
    decided = reader.json(f"/approvals/{approval}")
    assert decided["decided"]["reviewer_name"] == other.name
    assert (decided["decided"]["is_me"], decided["decided"]["channel"]) == (False, None)
    assert decided["missing"] == {"decided.channel": "NOT_RECORDED"}


def test_a_request_out_of_the_agents_scope_by_now_says_so(
    reader: Reader, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    approval = _approval(module_engine, pending_approval(gateway_engine, tenant))
    as_admin(
        module_engine,
        "DELETE FROM agent_subject_scopes WHERE agent_id = :a",
        a=tenant.agent.principal_id,
    )
    assert reader.json(f"/approvals/{approval}")["customer"]["in_agent_scope"] is False


def test_after_a_revocation_of_the_policy(
    reader: Reader, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    approval = _approval(module_engine, pending_approval(gateway_engine, tenant))
    revoke_policy_now(module_engine, tenant)
    body = reader.json(f"/approvals/{approval}")
    assert (body["approval_status"], body["request_state"]) == ("REVOKED", "REVOKED")
    assert body["policy"]["status"] == "revoked" and body["scale"] is None
    assert body["missing"]["scale"] == "NO_POLICY"
    assert body["cumulative"]["now"] is None
    assert body["missing"]["cumulative.now"] == "REQUEST_FINISHED"
    codes = {"POLICY_REVOKED", *(reason.value for reason in RevocationReason)}
    assert body["outcome_reason_code"] in codes


# --- the cumulative amount is T4's (DR-08) ------------------------------------------------


def _t4_numbers(
    connection: Connection, tenant: Tenant, action: StoredAction
) -> tuple[int | None, int | None]:
    """(T4's own number, the sum of the console's two parts)."""
    given = (connection, tenant.tenant_id, tenant.order_id, action.id)
    parts = cumulative_parts(*given)
    joined = None if parts is None else parts.refunded_before_minor + parts.in_flight_before_minor
    return cumulative_before_t4(*given), joined


def _assert_equal(gateway: Engine, tenant: Tenant, *expected: tuple[StoredAction, int]) -> None:
    """In one snapshot, for every request of the order."""
    with gateway.connect() as connection:
        connection.execute(text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"))
        for action, before in expected:
            assert _t4_numbers(connection, tenant, action) == (before, before)


def test_the_parts_with_a_later_reservation_paid_first(
    reader: Reader,
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
) -> None:
    first = submit(gateway_engine, tenant.agent, tenant.order_id, 6000)
    second = submit(gateway_engine, tenant.agent, tenant.order_id, 1000)
    third = submit(gateway_engine, tenant.agent, tenant.order_id, 2000)
    _assert_equal(gateway_engine, tenant, (first, 0), (second, 6000), (third, 7000))
    approve(gateway_engine, alice.reviewer, uuid.UUID(_approval(module_engine, second)))
    _pay(gateway_engine, executor_engine, tenant, second)
    # T4's number leaves out only the refunds of LATER reservations. So the refund of `second` is
    # not in the number of `first`, it is in that of `third`, and it is in its own: 6000 still in
    # flight and the 1000 it was paid. The page shows no such number for a paid request (below).
    _assert_equal(gateway_engine, tenant, (first, 0), (second, 7000), (third, 7000))

    def now(action: StoredAction) -> dict[str, Any] | None:
        body = reader.json(f"/approvals/{_approval(module_engine, action)}")
        found: dict[str, Any] | None = body["cumulative"]["now"]
        if found is not None:
            assert found.pop("observed_at") == body["observed_at"]
        return found

    assert now(first) == {
        "refunded_before_minor": 0,
        "in_flight_before_minor": 0,
        "own_minor": 6000,
        "total_minor": 6000,
    }
    assert now(second) is None  # paid: nothing of it is reserved any more
    assert now(third) == {
        "refunded_before_minor": 1000,
        "in_flight_before_minor": 6000,
        "own_minor": 2000,
        "total_minor": 9000,
    }


def test_the_parts_with_a_refund_that_belongs_to_no_request(
    reader: Reader, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    action = pending_approval(gateway_engine, tenant)
    as_admin(
        module_engine, "UPDATE orders SET refunded_minor = 1234 WHERE id = :o", o=tenant.order_id
    )
    _assert_equal(gateway_engine, tenant, (action, 1234))
    body = reader.json(f"/approvals/{_approval(module_engine, action)}")
    now, at_request = body["cumulative"]["now"], body["cumulative"]["at_request"]
    assert (now["refunded_before_minor"], now["total_minor"]) == (1234, 7234)
    assert at_request["amount_minor"] == 6000  # what T1 stored does not change


@pytest.mark.parametrize("shift", ["0 seconds", "1 second"])
def test_the_parts_do_not_depend_on_the_clock(
    tenant: Tenant, module_engine: Engine, gateway_engine: Engine, shift: str
) -> None:
    """Two requests created at the same instant, or the second one before the first."""
    first = submit(gateway_engine, tenant.agent, tenant.order_id, 1000)
    second = submit(gateway_engine, tenant.agent, tenant.order_id, 2000)
    _unguarded(
        module_engine,
        "action_requests",
        "UPDATE action_requests SET created_at = "
        "(SELECT created_at FROM action_requests WHERE id = :first) "
        "- CAST(:shift AS interval) WHERE id = :second",
        first=first.id,
        second=second.id,
        shift=shift,
    )
    _assert_equal(gateway_engine, tenant, (first, 0), (second, 1000))


def test_the_parts_with_a_reservation_that_ended_or_is_unknown(
    alice: Person,
    tenant: Tenant,
    module_engine: Engine,
    gateway_engine: Engine,
    executor_engine: Engine,
) -> None:
    lost, _grant = unknown(gateway_engine, executor_engine, tenant)  # 1000, and it still counts
    ended = submit(gateway_engine, tenant.agent, tenant.order_id, 6000)
    last = submit(gateway_engine, tenant.agent, tenant.order_id, 2000)
    _assert_equal(gateway_engine, tenant, (lost, 0), (ended, 1000), (last, 7000))
    reject(gateway_engine, alice.reviewer, uuid.UUID(_approval(module_engine, ended)))
    _assert_equal(gateway_engine, tenant, (lost, 0), (ended, 1000), (last, 1000))


def test_the_parts_of_a_request_of_another_tenant_or_order(
    tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    action = pending_approval(gateway_engine, tenant)
    other = make_tenant(module_engine)
    with gateway_engine.connect() as connection:
        for wrong in (other, replace(tenant, order_id=other.order_id)):
            assert _t4_numbers(connection, wrong, action) == (None, None)


# --- missing facts ------------------------------------------------------------------------


def test_an_unknown_first_reading_is_null(
    reader: Reader, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    action = pending_approval(gateway_engine, tenant)
    _unguarded(
        module_engine,
        "action_requests",
        "UPDATE action_requests SET cumulative_minor = NULL WHERE id = :r",
        r=action.id,
    )
    body = reader.json(f"/approvals/{_approval(module_engine, action)}")
    assert body["cumulative"]["at_request"] is None
    assert body["missing"] == {"cumulative.at_request": "NOT_RECORDED"}
    assert body["cumulative"]["now"]["total_minor"] == 6000


@pytest.mark.parametrize("stored", ["{}", '{"amount_minor":"6000"}', "not json"])
def test_unreadable_arguments_are_null_and_the_page_is_there(
    reader: Reader, tenant: Tenant, module_engine: Engine, gateway_engine: Engine, stored: str
) -> None:
    action = pending_approval(gateway_engine, tenant)
    _unguarded(
        module_engine,
        "action_requests",
        "UPDATE action_requests SET args_canonical = :s WHERE id = :r",
        s=stored,
        r=action.id,
    )
    approval = _approval(module_engine, action)
    [item] = reader.json("/approvals")["items"]
    assert item["action"] is None and item["customer"] == {"name": "c"}
    body = reader.json(f"/approvals/{approval}")
    assert body["action"] is None and body["cumulative"]["now"] is None
    assert body["missing"]["action"] == body["missing"]["cumulative.now"] == "ARGUMENTS_UNUSABLE"
    for page in ("approvals", f"approvals/{approval}"):
        html = reader.browser.get(page)
        assert html.status == 200 and "Dato no disponible" in html.text


def test_another_requests_unreadable_arguments_cost_one_number_only(
    reader: Reader, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    """The sum over the earlier reservations fails in PostgreSQL: the rest is still shown."""
    broken = submit(gateway_engine, tenant.agent, tenant.order_id, 1000)
    action = pending_approval(gateway_engine, tenant)
    _unguarded(
        module_engine,
        "action_requests",
        "UPDATE action_requests SET args_canonical = 'not json' WHERE id = :r",
        r=broken.id,
    )
    body = reader.json(f"/approvals/{_approval(module_engine, action)}")
    assert body["cumulative"]["now"] is None
    assert body["missing"] == {"cumulative.now": "NOT_COMPUTED"}
    assert body["cumulative"]["at_request"]["amount_minor"] == 7000
    assert body["scale"] is not None and len(body["events"]) == 2


def test_an_order_that_is_gone_is_null(
    reader: Reader, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    action = pending_approval(gateway_engine, tenant)
    as_admin(module_engine, "DELETE FROM orders WHERE id = :o", o=tenant.order_id)
    body = reader.json(f"/approvals/{_approval(module_engine, action)}")
    assert (body["order"], body["customer"], body["cumulative"]["now"]) == (None, None, None)
    assert body["missing"] == {
        "customer": "ORDER_NOT_FOUND",
        "order": "ORDER_NOT_FOUND",
        "cumulative.now": "ORDER_NOT_FOUND",
    }


# --- a read opens no write ----------------------------------------------------------------


def test_every_read_is_one_read_only_transaction(
    alice: Person, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    approval = uuid.UUID(_approval(module_engine, pending_approval(gateway_engine, tenant)))
    store = EngineConsoleReadStore(gateway_engine)
    statements: list[str] = []

    def record(_c: object, _cursor: object, statement: str, *_rest: object) -> None:
        statements.append(statement)

    event.listen(gateway_engine, "before_cursor_execute", record)
    try:
        for read in (
            lambda: store.overview(alice.reviewer, 60),
            lambda: store.queue(alice.reviewer, 20, None),
            lambda: store.detail(alice.reviewer, approval),
        ):
            statements.clear()
            assert read() is not None
            assert statements[0] == "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
            assert len([s for s in statements if "TRANSACTION" in s]) == 1
            reading = ("SELECT", "WITH", "SAVEPOINT", "RELEASE SAVEPOINT")
            assert all(s.lstrip().startswith(reading) for s in statements[1:])
    finally:
        event.remove(gateway_engine, "before_cursor_execute", record)

    # And PostgreSQL would refuse one: this login may insert audit events elsewhere.
    with store._snapshot() as connection:
        assert connection.execute(text("SHOW transaction_isolation")).scalar_one() == (
            "repeatable read"
        )
        with pytest.raises(DBAPIError) as raised:
            connection.execute(
                text("UPDATE orders SET refunded_minor = refunded_minor WHERE id = :o"),
                {"o": tenant.order_id},
            )
    assert getattr(raised.value.orig, "sqlstate", None) == READ_ONLY_SQL_TRANSACTION


def test_looking_changes_nothing(
    reader: Reader, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    action = pending_approval(gateway_engine, tenant)
    move_approval_deadline_into_the_past(module_engine, action.id)  # T2 would expire it
    approval = _approval(module_engine, action)

    def stored() -> list[Any]:
        with module_engine.connect() as connection:
            rows = "SELECT CAST(r AS text), CAST(a AS text) FROM action_requests r "
            rows += "JOIN approvals a ON a.action_request_id = r.id WHERE r.id = :r"
            return list(connection.execute(text(rows), {"r": action.id}).one())

    before, events = stored(), audit_count(module_engine)
    for page in ("", "approvals", f"approvals/{approval}"):
        for language in ("es", "en"):
            reader.browser.language = language
            assert reader.browser.get(page).status == 200
    assert stored() == before and audit_count(module_engine) == events


# --- the pages ----------------------------------------------------------------------------


def test_the_story(
    reader: Reader, alice: Person, tenant: Tenant, module_engine: Engine, gateway_engine: Engine
) -> None:
    """Home, inbox, decision: Alice sees the request, with a link to the confirmation page of
    each verb (TASK-044; what they lead to is test_console_decisions.py). The customer's name
    is hostile: it is shown escaped, and the console's own file is the only script."""
    as_admin(
        module_engine,
        "UPDATE customers SET name = :n WHERE tenant_id = :t",
        n=HOSTILE,
        t=tenant.tenant_id,
    )
    action = pending_approval(gateway_engine, tenant)
    approval = _approval(module_engine, action)
    browser = reader.browser
    home = browser.get()
    assert '<p class="figure">1</p>' in home.text and 'href="/es/approvals"' in home.text
    inbox = browser.get("approvals")
    decision = browser.get(f"approvals/{approval}")
    # One screen: the list, with this request selected, and the request beside it.
    for page in (inbox, decision):
        assert page.status == 200
        rows = re.findall(r'<a class="row" href="([^"]*)" aria-current="true"', page.text)
        assert rows == [f"/es/approvals/{approval}"]
        assert f'data-request-id="{action.id}"' in page.text
        path = f"/es/approvals/{approval}"
        assert sorted(_decision_links(page)) == [f"{path}/approve", f"{path}/reject"]
        assert " disabled" not in page.text
        assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page.text and HOSTILE not in page.text
        assert page.text.lower().count("<script") == 1
        assert len(THE_SCRIPT.findall(page.text)) == 1
        assert f"60,00{chr(0xA0)}€" in page.text
    logs = reader.stack.logs.everything()
    for private in (HOSTILE, "60,00", alice.reviewer.name, alice.login):
        assert private not in logs
