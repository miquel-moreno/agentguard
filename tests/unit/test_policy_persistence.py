"""DB-free tests of the policy loader, fact gathering and decide() with a fake connection.

The fake answers the exact statement objects the modules execute, so these tests pin the
branching and fail-closed logic. The SQL itself is covered by the owner-run integration
tests (tests/integration/test_policy_decisions.py).
"""

import json
import uuid
from types import SimpleNamespace
from typing import Any, cast

import pytest
from sqlalchemy import Connection

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.domain.canonical import sha256_hex
from agentguard.domain.evaluator import Decision, Facts
from agentguard.domain.tools import ToolCall, validate_tool_call
from agentguard.persistence import cumulative, locks, orders, policies
from agentguard.persistence.facts import gather_facts
from agentguard.persistence.policies import (
    PolicyUnavailable,
    PublishedPolicy,
    decide,
    load_locked_policy,
    load_published_policy,
)
from agentguard.seed import DEMO_POLICY_DOCUMENT
from agentguard.testing import hooks

TENANT = uuid.UUID("00000000-0000-4000-8000-00000000000a")
AGENT = Principal(TENANT, "acme", PrincipalType.AGENT, uuid.uuid4(), "support-bot")
REVIEWER = Principal(TENANT, "acme", PrincipalType.REVIEWER, uuid.uuid4(), "reviewer-alice")
VERSION_ID = uuid.UUID("00000000-0000-4000-8000-0000000000b1")
DEMO_SHA = sha256_hex(DEMO_POLICY_DOCUMENT)

IN_SCOPE_ORDER = uuid.UUID("11111111-1111-4111-8111-111111111111")
UNSCOPED_ORDER = uuid.UUID("22222222-2222-4222-8222-222222222222")
FOREIGN_ORDER = uuid.UUID("33333333-3333-4333-8333-333333333333")


class FakeResult:
    def __init__(self, row: object | None) -> None:
        self._row = row

    def one_or_none(self) -> object | None:
        return self._row

    def scalar_one_or_none(self) -> object | None:
        return self._row

    def scalar_one(self) -> object | None:  # TASK-017: the T1 cumulative query
        return self._row


class FakeConnection:
    """Answers the policy query with `policy_row` (or, given `reselected`, that row on
    the second selection), the status read under the lock from `statuses` (default
    always `published`), and order queries from two id sets. Records the locks."""

    def __init__(
        self,
        policy_row: object | None = None,
        *,
        statuses: tuple[str, ...] = (),
        reselected: object | None = None,
    ) -> None:
        self.policy_rows = [policy_row, reselected]
        self.selected: Any = None  # the row of the last selection (TASK-015: its content
        # is read again by id, under the lock, with _SELECT_POLICY_CONTENT)
        self.selections = 0
        self.statuses = list(statuses)
        self.locked: list[int] = []
        self.scoped = {IN_SCOPE_ORDER}
        self.in_tenant = {IN_SCOPE_ORDER, UNSCOPED_ORDER}
        self.statements: list[object] = []
        # TASK-017: T1 of a refund also takes the order lock and reads the order's
        # cumulative amount (nothing refunded or in flight here). Kept apart from
        # `locked`, which records the policy locks only.
        self.order_locked: list[int] = []
        self.cumulative_before = 0

    def execute(self, statement: object, params: dict[str, Any]) -> FakeResult:
        self.statements.append(statement)
        if statement is policies._SELECT_PUBLISHED_POLICY:
            assert params == {"tenant_id": TENANT}
            row = self.policy_rows[min(self.selections, 1)]
            self.selections += 1
            self.selected = row
            return FakeResult(row)
        if statement is locks._LOCK_SHARED:
            assert params["namespace"] == locks.POLICY_LOCK_NAMESPACE
            self.locked.append(params["key"])
            return FakeResult(None)
        if statement is locks._LOCK_EXCLUSIVE:
            assert params["namespace"] == locks.ORDER_LOCK_NAMESPACE
            self.order_locked.append(params["key"])
            return FakeResult(None)
        assert params["tenant_id"] == TENANT
        if statement is cumulative.T1_CUMULATIVE_BEFORE:
            return FakeResult(self.cumulative_before)
        if statement is policies._POLICY_STATUS:
            return FakeResult(self.statuses.pop(0) if self.statuses else "published")
        if statement is policies._SELECT_POLICY_CONTENT:
            assert params["policy_version_id"] == self.selected.id
            return FakeResult(self.selected)
        if statement is orders._SELECT_ORDER_FOR_AGENT:
            visible = self.scoped
        elif statement is orders._SELECT_ORDER_FOR_TENANT:
            visible = self.in_tenant
        else:
            raise AssertionError(f"unexpected statement {statement}")
        order_id = params["order_id"]
        if order_id not in visible:
            return FakeResult(None)
        return FakeResult(
            SimpleNamespace(
                id=order_id,
                tenant_id=TENANT,
                customer_id=uuid.uuid4(),
                total_minor=12_000,
                refunded_minor=0,
                currency="EUR",
            )
        )

    def as_connection(self) -> Connection:
        return cast(Connection, self)


def policy_row(
    document_text: str, sha256: str, version_id: uuid.UUID = VERSION_ID
) -> SimpleNamespace:
    return SimpleNamespace(id=version_id, document_text=document_text, sha256=sha256)


def demo_row(version_id: uuid.UUID = VERSION_ID) -> SimpleNamespace:
    # Key order and whitespace differ from canonical form, as JSONB text output does.
    return policy_row(json.dumps(DEMO_POLICY_DOCUMENT, indent=1), DEMO_SHA, version_id)


def refund(order_id: uuid.UUID, amount: int = 4_999) -> ToolCall:
    args = {"order_id": str(order_id), "amount_minor": amount, "currency": "EUR"}
    return validate_tool_call("refund.create", 1, args)


def read(order_id: uuid.UUID) -> ToolCall:
    return validate_tool_call("orders.read", 1, {"order_id": str(order_id)})


# --- load_published_policy ----------------------------------------------------------------


def test_loads_a_verified_valid_policy() -> None:
    loaded = load_published_policy(FakeConnection(demo_row()).as_connection(), TENANT)
    assert isinstance(loaded, PublishedPolicy)
    assert (loaded.meta.policy_version_id, loaded.meta.policy_sha256) == (VERSION_ID, DEMO_SHA)
    assert len(loaded.document.rules) == 4


def test_no_published_policy() -> None:
    loaded = load_published_policy(FakeConnection(None).as_connection(), TENANT)
    assert loaded == PolicyUnavailable("NO_POLICY", None, None)
    assert loaded.decision() == Decision("deny", "NO_POLICY", None, None, None)


def test_tampered_hash_is_an_integrity_error() -> None:
    row = policy_row(json.dumps(DEMO_POLICY_DOCUMENT), "0" * 64)
    loaded = load_published_policy(FakeConnection(row).as_connection(), TENANT)
    assert loaded == PolicyUnavailable("POLICY_INTEGRITY_ERROR", VERSION_ID, None)


def test_tampered_document_is_an_integrity_error() -> None:
    tampered = json.loads(json.dumps(DEMO_POLICY_DOCUMENT))
    tampered["rules"][0]["conditions"][1]["value"] = 2_000_000
    row = policy_row(json.dumps(tampered), DEMO_SHA)
    loaded = load_published_policy(FakeConnection(row).as_connection(), TENANT)
    assert isinstance(loaded, PolicyUnavailable)
    assert loaded.reason_code == "POLICY_INTEGRITY_ERROR"


def test_document_failing_the_model_is_invalid_with_verified_hash() -> None:
    document = {"schema_version": 1, "rules": []}
    row = policy_row(json.dumps(document), sha256_hex(document))
    loaded = load_published_policy(FakeConnection(row).as_connection(), TENANT)
    assert loaded == PolicyUnavailable("POLICY_INVALID", VERSION_ID, sha256_hex(document))


@pytest.mark.parametrize(
    "document_text",
    [
        '{"schema_version": 1.0, "rules": []}',
        '{"a": 1, "a": 2}',
        "not json",
        # Strict JSON, but no RFC 8785 canonical form here (beyond 2**53 - 1): no hash.
        '{"schema_version": 1, "rules": [], "n": 9007199254740992}',
    ],
    ids=["float", "duplicate-key", "garbage", "unsafe-integer"],
)
def test_document_that_is_not_strict_json_is_invalid(document_text: str) -> None:
    row = policy_row(document_text, "f" * 64)
    loaded = load_published_policy(FakeConnection(row).as_connection(), TENANT)
    assert loaded == PolicyUnavailable("POLICY_INVALID", VERSION_ID, None)


# --- gather_facts ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("order_id", "expected"),
    [
        (IN_SCOPE_ORDER, Facts(subject_in_scope=True, resource_tenant_matches=True)),
        (UNSCOPED_ORDER, Facts(subject_in_scope=False, resource_tenant_matches=True)),
        (FOREIGN_ORDER, Facts(subject_in_scope=False, resource_tenant_matches=False)),
    ],
    ids=["in-scope", "unscoped", "other-tenant-or-missing"],
)
def test_agent_facts(order_id: uuid.UUID, expected: Facts) -> None:
    connection = FakeConnection()
    assert gather_facts(connection.as_connection(), AGENT, refund(order_id)) == expected
    assert gather_facts(connection.as_connection(), AGENT, read(order_id)) == expected


def test_in_scope_hit_needs_only_the_scoped_query() -> None:
    connection = FakeConnection()
    gather_facts(connection.as_connection(), AGENT, read(IN_SCOPE_ORDER))
    assert connection.statements == [orders._SELECT_ORDER_FOR_AGENT]


def test_reviewer_is_never_in_scope() -> None:
    connection = FakeConnection()
    facts = gather_facts(connection.as_connection(), REVIEWER, read(IN_SCOPE_ORDER))
    assert facts == Facts(subject_in_scope=False, resource_tenant_matches=True)
    assert orders._SELECT_ORDER_FOR_AGENT not in connection.statements


# --- decide -----------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("call", "expected"),
    [
        (refund(IN_SCOPE_ORDER, 4_999), ("allow", "REFUND_WITHIN_AUTO_LIMIT")),
        (refund(IN_SCOPE_ORDER, 12_000), ("require_approval", "REFUND_NEEDS_APPROVAL")),
        (refund(IN_SCOPE_ORDER, 20_001), ("deny", "REFUND_ABOVE_APPROVAL_LIMIT")),
        # Out of scope: denied by the guard (TASK-015); was NO_MATCHING_RULE.
        (refund(UNSCOPED_ORDER, 4_999), ("deny", "RESOURCE_OUT_OF_SCOPE")),
        (refund(FOREIGN_ORDER, 4_999), ("deny", "RESOURCE_OUT_OF_SCOPE")),
        (read(IN_SCOPE_ORDER), ("allow", "ORDER_READ_IN_SCOPE")),
        (read(FOREIGN_ORDER), ("deny", "RESOURCE_OUT_OF_SCOPE")),
    ],
)
def test_decide(call: ToolCall, expected: tuple[str, str]) -> None:
    decision = decide(FakeConnection(demo_row()).as_connection(), AGENT, call)
    assert (decision.effect, decision.reason_code) == expected
    assert (decision.policy_version_id, decision.policy_sha256) == (VERSION_ID, DEMO_SHA)


def test_decide_fails_closed_without_policy_and_skips_facts() -> None:
    connection = FakeConnection(None)
    decision = decide(connection.as_connection(), AGENT, refund(IN_SCOPE_ORDER))
    assert decision == Decision("deny", "NO_POLICY", None, None, None)
    assert connection.statements == [policies._SELECT_PUBLISHED_POLICY]


def test_decide_with_tampered_policy_denies_even_a_small_refund() -> None:
    row = policy_row(json.dumps(DEMO_POLICY_DOCUMENT), "0" * 64)
    decision = decide(FakeConnection(row).as_connection(), AGENT, refund(IN_SCOPE_ORDER, 1))
    assert decision == Decision("deny", "POLICY_INTEGRITY_ERROR", None, VERSION_ID, None)


# --- T1 holds the shared policy lock (TASK-012) -------------------------------------------

OTHER_VERSION = uuid.UUID("00000000-0000-4000-8000-0000000000b2")


def test_t1_locks_the_selected_version_then_rereads_its_status() -> None:
    connection = FakeConnection(demo_row())
    decision = decide(connection.as_connection(), AGENT, refund(IN_SCOPE_ORDER))
    assert decision.policy_version_id == VERSION_ID
    assert connection.locked == [locks.policy_lock_key(VERSION_ID)]
    # Order: select -> shared lock -> status under the lock -> facts.
    assert connection.statements[:3] == [
        policies._SELECT_PUBLISHED_POLICY,
        locks._LOCK_SHARED,
        policies._POLICY_STATUS,
    ]


def test_t1_reselects_once_when_the_version_was_revoked_meanwhile() -> None:
    connection = FakeConnection(
        demo_row(), statuses=("revoked", "published"), reselected=demo_row(OTHER_VERSION)
    )
    decision = decide(connection.as_connection(), AGENT, refund(IN_SCOPE_ORDER))
    assert (decision.effect, decision.policy_version_id) == ("allow", OTHER_VERSION)
    assert connection.selections == 2
    assert connection.locked == [
        locks.policy_lock_key(VERSION_ID),
        locks.policy_lock_key(OTHER_VERSION),
    ]


def test_t1_fails_closed_when_no_version_is_published_after_the_revocation() -> None:
    connection = FakeConnection(demo_row(), statuses=("revoked",), reselected=None)
    decision = decide(connection.as_connection(), AGENT, refund(IN_SCOPE_ORDER))
    assert decision == Decision("deny", "NO_POLICY", None, None, None)
    assert connection.selections == 2
    assert orders._SELECT_ORDER_FOR_AGENT not in connection.statements


def test_t1_selects_at_most_twice_then_fails_closed() -> None:
    connection = FakeConnection(
        demo_row(), statuses=("revoked", "revoked"), reselected=demo_row(OTHER_VERSION)
    )
    loaded = load_locked_policy(connection.as_connection(), TENANT)
    assert loaded == PolicyUnavailable("NO_POLICY", None, None)
    assert connection.selections == 2
    assert len(connection.locked) == 2


def test_t1_reaches_its_pause_point_after_the_lock(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AGENTGUARD_ENV", "test")
    monkeypatch.setenv("AGENTGUARD_TEST_HOOKS", "1")
    connection = FakeConnection(demo_row())
    seen: list[int] = []
    with hooks.installed({hooks.T1_AFTER_POLICY_LOCK: lambda: seen.append(len(connection.locked))}):
        decide(connection.as_connection(), AGENT, refund(IN_SCOPE_ORDER))
    assert seen == [1]  # reached once, with the lock already taken
