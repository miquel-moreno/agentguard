"""Integration: published-policy loading, facts and decide() on the seeded database.

Runs on the seeded module database inside a rolled-back transaction. Setup that needs
privileges the gateway lacks (tampering, inserting rows) runs as the superuser first;
the code under test then runs under SET LOCAL ROLE agentguard_gateway. Owner-run only.
"""

import json
import uuid

import pytest
from sqlalchemy import Connection, text

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.domain.canonical import sha256_hex
from agentguard.domain.evaluator import Decision, Facts
from agentguard.domain.tools import ToolCall, validate_tool_call
from agentguard.persistence.facts import gather_facts
from agentguard.persistence.policies import (
    PolicyUnavailable,
    PublishedPolicy,
    decide,
    load_published_policy,
)
from agentguard.seed import DEMO_POLICY_DOCUMENT, seed_id
from tests.integration.dbutil import (
    GATEWAY,
    POLICY_ADMIN,
    set_local_role,
    tamper_published_policy,
)

pytestmark = pytest.mark.integration

ACME = seed_id("acme/tenant")
GLOBEX = seed_id("globex/tenant")
ACME_POLICY = seed_id("acme/policy/1")
GLOBEX_POLICY = seed_id("globex/policy/1")
DEMO_SHA = sha256_hex(DEMO_POLICY_DOCUMENT)

ACME_AGENT = Principal(
    ACME, "acme", PrincipalType.AGENT, seed_id("acme/agent/support-bot"), "support-bot"
)
GLOBEX_AGENT = Principal(
    GLOBEX, "globex", PrincipalType.AGENT, seed_id("globex/agent/support-bot"), "support-bot"
)

ACME_ORDER = seed_id("acme/order-1")  # customer ada, in support-bot's scope
GLOBEX_ORDER = seed_id("globex/order-1")

IN_SCOPE = Facts(subject_in_scope=True, resource_tenant_matches=True)
UNSCOPED = Facts(subject_in_scope=False, resource_tenant_matches=True)
FOREIGN = Facts(subject_in_scope=False, resource_tenant_matches=False)


def refund(order_id: uuid.UUID, amount: int) -> ToolCall:
    args = {"order_id": str(order_id), "amount_minor": amount, "currency": "EUR"}
    return validate_tool_call("refund.create", 1, args)


def read(order_id: uuid.UUID) -> ToolCall:
    return validate_tool_call("orders.read", 1, {"order_id": str(order_id)})


def _insert_unscoped_order(db: Connection) -> uuid.UUID:
    """An acme order whose customer is in no agent's scope (superuser)."""
    customer_id = uuid.uuid4()
    order_id = uuid.uuid4()
    db.execute(
        text("INSERT INTO customers (id, tenant_id, name) VALUES (:id, :tenant_id, 'Zoe Example')"),
        {"id": customer_id, "tenant_id": ACME},
    )
    db.execute(
        text(
            "INSERT INTO orders (id, tenant_id, customer_id, total_minor, currency) "
            "VALUES (:id, :tenant_id, :customer_id, 1000, 'EUR')"
        ),
        {"id": order_id, "tenant_id": ACME, "customer_id": customer_id},
    )
    return order_id


def _revoke_acme_policy(db: Connection) -> None:
    set_local_role(db, POLICY_ADMIN)
    result = db.execute(
        text(
            "UPDATE policy_versions SET status = 'revoked', revoked_at = clock_timestamp() "
            "WHERE tenant_id = :tenant_id AND status = 'published'"
        ),
        {"tenant_id": ACME},
    )
    assert result.rowcount == 1
    db.execute(text("RESET ROLE"))


def _publish_acme_v2(db: Connection, document_json: str, sha256: str) -> uuid.UUID:
    """Publish a second acme version (superuser; T-007 adds the publication path)."""
    version_id = uuid.uuid4()
    db.execute(
        text(
            "INSERT INTO policy_versions "
            "(id, tenant_id, version, status, document, sha256, published_at) "
            "VALUES (:id, :tenant_id, 2, 'published', CAST(:document AS jsonb), :sha256, "
            "clock_timestamp())"
        ),
        {"id": version_id, "tenant_id": ACME, "document": document_json, "sha256": sha256},
    )
    return version_id


# --- load_published_policy ------------------------------------------------------------


@pytest.mark.parametrize(
    ("tenant_id", "version_id"), [(ACME, ACME_POLICY), (GLOBEX, GLOBEX_POLICY)]
)
def test_seeded_policy_loads_and_verifies(
    db: Connection, tenant_id: uuid.UUID, version_id: uuid.UUID
) -> None:
    set_local_role(db, GATEWAY)

    loaded = load_published_policy(db, tenant_id)

    assert isinstance(loaded, PublishedPolicy)
    assert loaded.meta.policy_version_id == version_id
    assert loaded.meta.policy_sha256 == DEMO_SHA
    assert [rule.id for rule in loaded.document.rules][-1] == "orders-read-in-scope"


def test_no_policy_after_revoking(db: Connection) -> None:
    _revoke_acme_policy(db)
    set_local_role(db, GATEWAY)

    assert load_published_policy(db, ACME) == PolicyUnavailable("NO_POLICY", None, None)
    # The other tenant is unaffected.
    assert isinstance(load_published_policy(db, GLOBEX), PublishedPolicy)


def test_integrity_error_after_tampering_the_stored_hash(db: Connection) -> None:
    # Deliberate out-of-protocol corruption (0011 trigger disabled for it, TASK-015).
    tamper_published_policy(
        db,
        "UPDATE policy_versions SET sha256 = repeat('0', 64) WHERE tenant_id = :tenant_id",
        {"tenant_id": ACME},
    )
    set_local_role(db, GATEWAY)

    loaded = load_published_policy(db, ACME)

    assert loaded == PolicyUnavailable("POLICY_INTEGRITY_ERROR", ACME_POLICY, None)


def test_integrity_error_after_tampering_the_document(db: Connection) -> None:
    # Deliberate out-of-protocol corruption (0011 trigger disabled for it, TASK-015).
    tamper_published_policy(
        db,
        "UPDATE policy_versions "
        "SET document = jsonb_set(document, '{rules,0,conditions,1,value}', '2000000') "
        "WHERE tenant_id = :tenant_id",
        {"tenant_id": ACME},
    )
    set_local_role(db, GATEWAY)

    loaded = load_published_policy(db, ACME)

    assert isinstance(loaded, PolicyUnavailable)
    assert loaded.reason_code == "POLICY_INTEGRITY_ERROR"


def test_invalid_published_document(db: Connection) -> None:
    document = {"schema_version": 1, "rules": []}
    _revoke_acme_policy(db)
    version_id = _publish_acme_v2(db, json.dumps(document), sha256_hex(document))
    set_local_role(db, GATEWAY)

    loaded = load_published_policy(db, ACME)

    assert loaded == PolicyUnavailable("POLICY_INVALID", version_id, sha256_hex(document))


def test_published_document_with_a_float_is_invalid(db: Connection) -> None:
    _revoke_acme_policy(db)
    version_id = _publish_acme_v2(db, '{"schema_version": 1.0, "rules": []}', "a" * 64)
    set_local_role(db, GATEWAY)

    loaded = load_published_policy(db, ACME)

    assert loaded == PolicyUnavailable("POLICY_INVALID", version_id, None)


# --- gather_facts ---------------------------------------------------------------------------


def test_facts_for_acme_and_globex_orders(db: Connection) -> None:
    unscoped = _insert_unscoped_order(db)
    set_local_role(db, GATEWAY)

    assert gather_facts(db, ACME_AGENT, refund(ACME_ORDER, 100)) == IN_SCOPE
    assert gather_facts(db, ACME_AGENT, read(ACME_ORDER)) == IN_SCOPE
    assert gather_facts(db, ACME_AGENT, read(unscoped)) == UNSCOPED
    assert gather_facts(db, ACME_AGENT, read(GLOBEX_ORDER)) == FOREIGN
    assert gather_facts(db, ACME_AGENT, read(uuid.uuid4())) == FOREIGN
    assert gather_facts(db, GLOBEX_AGENT, read(GLOBEX_ORDER)) == IN_SCOPE
    assert gather_facts(db, GLOBEX_AGENT, read(ACME_ORDER)) == FOREIGN
    assert gather_facts(db, GLOBEX_AGENT, read(unscoped)) == FOREIGN


# --- decide (always under the gateway role) --------------------------------------------------


@pytest.mark.parametrize(
    ("principal", "call", "expected"),
    [
        (
            ACME_AGENT,
            refund(ACME_ORDER, 4_999),
            ("allow", "REFUND_WITHIN_AUTO_LIMIT", "refund-allow-small"),
        ),
        (
            ACME_AGENT,
            refund(ACME_ORDER, 12_000),
            ("require_approval", "REFUND_NEEDS_APPROVAL", "refund-require-approval"),
        ),
        (
            ACME_AGENT,
            refund(ACME_ORDER, 20_001),
            ("deny", "REFUND_ABOVE_APPROVAL_LIMIT", "refund-deny-above-approval-limit"),
        ),
        # Out of scope: the guard (TASK-015) denies; was NO_MATCHING_RULE.
        (ACME_AGENT, refund(GLOBEX_ORDER, 4_999), ("deny", "RESOURCE_OUT_OF_SCOPE", None)),
        (ACME_AGENT, read(ACME_ORDER), ("allow", "ORDER_READ_IN_SCOPE", "orders-read-in-scope")),
        (ACME_AGENT, read(GLOBEX_ORDER), ("deny", "RESOURCE_OUT_OF_SCOPE", None)),
        (
            GLOBEX_AGENT,
            read(GLOBEX_ORDER),
            ("allow", "ORDER_READ_IN_SCOPE", "orders-read-in-scope"),
        ),
        (GLOBEX_AGENT, refund(ACME_ORDER, 1), ("deny", "RESOURCE_OUT_OF_SCOPE", None)),
    ],
)
def test_decide_under_gateway_role(
    db: Connection, principal: Principal, call: ToolCall, expected: tuple[str, str, str | None]
) -> None:
    set_local_role(db, GATEWAY)

    decision = decide(db, principal, call)

    assert (decision.effect, decision.reason_code, decision.rule_id) == expected
    policy_id = ACME_POLICY if principal.tenant_id == ACME else GLOBEX_POLICY
    assert (decision.policy_version_id, decision.policy_sha256) == (policy_id, DEMO_SHA)


def test_decide_out_of_scope_order_is_denied(db: Connection) -> None:
    unscoped = _insert_unscoped_order(db)
    set_local_role(db, GATEWAY)

    for call in (read(unscoped), refund(unscoped, 1)):
        decision = decide(db, ACME_AGENT, call)
        # The guard (TASK-015); was NO_MATCHING_RULE.
        assert (decision.effect, decision.reason_code) == ("deny", "RESOURCE_OUT_OF_SCOPE")


def test_decide_without_policy_is_no_policy(db: Connection) -> None:
    _revoke_acme_policy(db)
    set_local_role(db, GATEWAY)

    assert decide(db, ACME_AGENT, refund(ACME_ORDER, 1)) == Decision(
        "deny", "NO_POLICY", None, None, None
    )


def test_decide_with_tampered_policy_is_integrity_error(db: Connection) -> None:
    # Deliberate out-of-protocol corruption (0011 trigger disabled for it, TASK-015).
    tamper_published_policy(
        db,
        "UPDATE policy_versions SET sha256 = repeat('0', 64) WHERE tenant_id = :tenant_id",
        {"tenant_id": ACME},
    )
    set_local_role(db, GATEWAY)

    assert decide(db, ACME_AGENT, refund(ACME_ORDER, 1)) == Decision(
        "deny", "POLICY_INTEGRITY_ERROR", None, ACME_POLICY, None
    )


def test_gateway_role_is_active_during_decide(db: Connection) -> None:
    set_local_role(db, GATEWAY)
    assert db.execute(text("SELECT current_user")).scalar_one() == GATEWAY
    assert decide(db, ACME_AGENT, read(ACME_ORDER)).effect == "allow"
