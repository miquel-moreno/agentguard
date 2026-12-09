"""Regression proof for the second external review (2026-12-09, `071c378`, finding R01,
`docs/audits/2026-12-09_phase3r_review_result.md` §3 R01), against PostgreSQL. Owner-run.

The auditor's non-monotone, valid policy: `deny` for a cumulative amount <= 1000,
`require_approval` for 1000 < cumulative <= 2000, `allow` above 2000. On an empty order:

1. A requests 1500: cumulative 1500, `PENDING_APPROVAL`;
2. B requests 1000: cumulative 2500 (A's reservation counts), `allow`, T3 issues its grant;
3. A leaves flight without an effect: a reviewer rejects it (first test), or its approval
   deadline passes and T2 expires it (second test);
4. T4 of B: B's contractual cumulative is now 1000, for which the very policy version B
   was decided under says `deny`.

Expected (TASK-022, decision C4 refined, R01): T4 re-evaluates that immutable version at
the recomputed cumulative and never executes under a less restrictive outcome: B ends
`FAILED POLICY_STRICTER_AT_EXECUTION`, its grant `EXPIRED`, no refund row, the order's
`refunded_minor` unchanged. On `071c378` T4 only checks `1000 <= 2500` and executes B:
each test fails there **by assertion** (`SUCCEEDED, EXECUTED` instead of `FAILED,
POLICY_STRICTER_AT_EXECUTION`).

Only fixtures and helpers that exist unchanged in both `071c378` and the remediation
(checked with `git show 071c378:<path>`): the module fixtures of
`tests/integration/conftest.py` (imported below, because this directory has no conftest
of its own and `scripts/regression-proof-db` copies only this file and `__init__.py`),
`tests/integration/services.py` (`make_tenant`, `make_reviewer`) and
`tests/integration/revocation_support.py` (`submit`, `issue`, `approval_of`, `reject`,
`approve`, `move_approval_deadline_into_the_past`, `t4`, `state`, `grant_status`,
`refund_count`), `tests/integration/invariants.py` (`assert_global_invariants`). The
reason code is compared as text, so the file imports and collects on `071c378`.

    bash scripts/regression-proof-db --docker "sudo docker"
"""

import uuid

import pytest
from sqlalchemy import Engine, text

from agentguard.domain.actions import ActionState
from agentguard.domain.canonical import JsonValue
from agentguard.persistence.actions import StoredAction
from tests.integration import conftest as integration_fixtures
from tests.integration.invariants import assert_global_invariants
from tests.integration.revocation_support import (
    approval_of,
    approve,
    grant_status,
    issue,
    move_approval_deadline_into_the_past,
    refund_count,
    reject,
    state,
    submit,
    t4,
)
from tests.integration.services import Tenant, make_reviewer, make_tenant

pytestmark = pytest.mark.integration

# The integration fixtures this module uses (fresh migrated module database, seed,
# service logins, engines as gateway_app / executor_app), bound here by name because no
# conftest applies to this directory. pytest registers a fixture under its own name.
module_database_url = integration_fixtures.module_database_url
module_engine = integration_fixtures.module_engine
first_seed_counts = integration_fixtures.first_seed_counts
service_logins = integration_fixtures.service_logins
gateway_engine = integration_fixtures.gateway_engine
executor_engine = integration_fixtures.executor_engine

STRICTER = "POLICY_STRICTER_AT_EXECUTION"
A_AMOUNT = 1_500
B_AMOUNT = 1_000
ORDER_TOTAL = 10_000


def _rule(rule_id: str, effect: str, reason: str, *conditions: JsonValue) -> JsonValue:
    return {
        "id": rule_id,
        "effect": effect,
        "reason_code": reason,
        "conditions": [{"type": "tool_is", "value": "refund.create"}, *conditions],
    }


# The auditor's policy (review §3 R01), valid under the v1 policy model.
NON_MONOTONE_POLICY: dict[str, JsonValue] = {
    "schema_version": 1,
    "rules": [
        _rule("low", "deny", "LOW_DENY", {"type": "amount_lte", "value": 1000}),
        _rule(
            "mid",
            "require_approval",
            "MID_APPROVAL",
            {"type": "amount_gt", "value": 1000},
            {"type": "amount_lte", "value": 2000},
        ),
        _rule("high", "allow", "HIGH_ALLOW", {"type": "amount_gt", "value": 2000}),
    ],
}


def _refunded(admin: Engine, tenant: Tenant) -> int:
    with admin.connect() as connection:
        value: int = connection.execute(
            text("SELECT refunded_minor FROM orders WHERE id = :o"), {"o": tenant.order_id}
        ).scalar_one()
    return value


def _a_pending_and_b_authorized_with_a_grant(
    admin: Engine, gateway: Engine
) -> tuple[Tenant, StoredAction, StoredAction, uuid.UUID]:
    """Steps 1-2: (tenant, A, B, B's grant id), the reviewer created for step 3."""
    tenant = make_tenant(admin, total_minor=ORDER_TOTAL, document=NON_MONOTONE_POLICY)
    a = submit(gateway, tenant.agent, tenant.order_id, A_AMOUNT)
    assert a.state is ActionState.PENDING_APPROVAL
    b = submit(gateway, tenant.agent, tenant.order_id, B_AMOUNT)
    assert (b.state, b.reason_code) == (ActionState.AUTHORIZED, "HIGH_ALLOW")
    grant_b = issue(gateway, tenant, b)  # T3: B is EXECUTING with an ISSUED grant
    return tenant, a, b, grant_b


def _assert_b_failed_stricter_without_effect(
    admin: Engine, executor: Engine, tenant: Tenant, b: StoredAction, grant_b: uuid.UUID
) -> None:
    outcome = t4(executor, grant_b)

    assert (outcome.state, str(outcome.reason_code)) == (ActionState.FAILED, STRICTER)
    assert state(admin, b.id) is ActionState.FAILED
    assert grant_status(admin, grant_b) == "EXPIRED"
    assert refund_count(admin, tenant.tenant_id) == 0
    assert _refunded(admin, tenant) == 0
    assert_global_invariants(admin, tenant.slug, tenant.tenant_id)


def test_r01_a_rejected_reservation_never_relaxes_a_later_requests_t4(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine
) -> None:
    tenant, a, b, grant_b = _a_pending_and_b_authorized_with_a_grant(module_engine, gateway_engine)
    reviewer = make_reviewer(module_engine, tenant, "reviewer-r01-reject")
    approval_id, _ = approval_of(module_engine, a.id)
    assert reject(gateway_engine, reviewer, approval_id) is not None
    assert state(module_engine, a.id) is ActionState.REJECTED

    _assert_b_failed_stricter_without_effect(module_engine, executor_engine, tenant, b, grant_b)


def test_r01_an_expired_reservation_never_relaxes_a_later_requests_t4(
    module_engine: Engine, gateway_engine: Engine, executor_engine: Engine
) -> None:
    tenant, a, b, grant_b = _a_pending_and_b_authorized_with_a_grant(module_engine, gateway_engine)
    reviewer = make_reviewer(module_engine, tenant, "reviewer-r01-expire")
    approval_id, _ = approval_of(module_engine, a.id)
    move_approval_deadline_into_the_past(module_engine, a.id)
    # T2 after the deadline: the approval and A are concluded EXPIRED, whatever the verdict.
    assert approve(gateway_engine, reviewer, approval_id) is not None
    assert state(module_engine, a.id) is ActionState.EXPIRED

    _assert_b_failed_stricter_without_effect(module_engine, executor_engine, tenant, b, grant_b)
