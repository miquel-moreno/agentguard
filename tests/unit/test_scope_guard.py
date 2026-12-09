"""TASK-015 regressions (external audit 2026-12-08, H03 and M06), written before the fix.

- U1-U4: the non-configurable tenant/scope guard in `evaluate` (H03): a valid policy
  that omits `subject_in_scope` / `resource_tenant_matches` still cannot authorize an
  out-of-scope or other-tenant resource; `RESOURCE_OUT_OF_SCOPE` is reserved.
- T4 re-checks the scope at the linearization point (contract C2 = A): the pure
  decision, and the query (the same statement the T1 facts use).
- T1 reads the policy document, hash and status under the shared policy lock (M06).
- Revoking an API key prints a fixed hint: new calls only, not existing authorizations.
"""

import dataclasses
import json
import uuid
from types import SimpleNamespace
from typing import Any, cast

import pytest
from sqlalchemy import Connection

from agentguard.auth.principal import Principal, PrincipalType
from agentguard.cli import keys as keys_cli
from agentguard.domain.actions import ActionState
from agentguard.domain.canonical import JsonValue, sha256_hex
from agentguard.domain.evaluator import (
    Decision,
    Facts,
    PolicyMeta,
    evaluate,
    evaluate_document,
)
from agentguard.domain.execution import (
    ApplyRefund,
    Conclude,
    GrantStatus,
    ReasonCode,
    Refuse,
    decide_execution,
)
from agentguard.domain.policy import (
    SYSTEM_REASON_CODES,
    Effect,
    PolicyInvalidError,
    parse_policy,
)
from agentguard.domain.tools import ToolCall, validate_tool_call
from agentguard.executor import service as executor_service
from agentguard.persistence import cumulative, locks, orders, policies
from agentguard.persistence.policies import decide
from agentguard.seed import DEMO_POLICY_DOCUMENT
from tests.unit.test_execution_logic import (
    AUTHORIZED_AT,
    GRANT_ROW,
    ORDER,
    ORDER_ROW,
    POLICY_ROW,
    REQUEST_ROW,
)

GUARD = "RESOURCE_OUT_OF_SCOPE"
META = PolicyMeta(uuid.UUID("00000000-0000-4000-8000-0000000000c1"), "c" * 64)
ORDER_ID = "6f1c2a7e-3b4d-4e8f-9a1b-2c3d4e5f6a7b"

IN_SCOPE = Facts(subject_in_scope=True, resource_tenant_matches=True)
OUT_OF_SCOPE_FACTS = [
    Facts(subject_in_scope=False, resource_tenant_matches=True),  # other customer
    Facts(subject_in_scope=True, resource_tenant_matches=False),  # other tenant
    Facts(subject_in_scope=False, resource_tenant_matches=False),  # other tenant / missing
]
FACT_IDS = ["other-customer", "tenant-mismatch", "other-tenant-or-missing"]


def _refund(amount: int = 1_000) -> ToolCall:
    return validate_tool_call(
        "refund.create", 1, {"order_id": ORDER_ID, "amount_minor": amount, "currency": "EUR"}
    )


def _read() -> ToolCall:
    return validate_tool_call("orders.read", 1, {"order_id": ORDER_ID})


def _only_tool_is(effect: str, tool: str) -> dict[str, Any]:
    """A valid policy whose single rule has only `tool_is` (no scope conditions)."""
    return {
        "schema_version": 1,
        "rules": [
            {
                "id": "only-tool",
                "effect": effect,
                "reason_code": "ONLY_TOOL",
                "conditions": [{"type": "tool_is", "value": tool}],
            }
        ],
    }


ALLOW_REFUND = _only_tool_is("allow", "refund.create")
APPROVE_REFUND = _only_tool_is("require_approval", "refund.create")
ALLOW_READ = _only_tool_is("allow", "orders.read")


def _guard_denial(meta: PolicyMeta = META) -> Decision:
    return Decision("deny", GUARD, None, meta.policy_version_id, meta.policy_sha256)


# --- U1-U3: the guard runs before every rule ----------------------------------------------


@pytest.mark.parametrize("facts", OUT_OF_SCOPE_FACTS, ids=FACT_IDS)
def test_u1_allow_with_only_tool_is_cannot_authorize_out_of_scope(facts: Facts) -> None:
    document = parse_policy(ALLOW_REFUND)  # valid: the scope conditions are optional
    assert evaluate(document, META, _refund(), facts) == _guard_denial()


@pytest.mark.parametrize("facts", OUT_OF_SCOPE_FACTS, ids=FACT_IDS)
@pytest.mark.parametrize(
    ("document", "call"),
    [(APPROVE_REFUND, _refund()), (ALLOW_READ, _read())],
    ids=["require-approval-refund", "allow-orders-read"],
)
def test_u2_approval_and_read_rules_cannot_authorize_out_of_scope(
    document: dict[str, Any], call: ToolCall, facts: Facts
) -> None:
    assert evaluate(parse_policy(document), META, call, facts) == _guard_denial()


@pytest.mark.parametrize(
    ("document", "call", "effect"),
    [
        (ALLOW_REFUND, _refund(), "allow"),
        (APPROVE_REFUND, _refund(), "require_approval"),
        (ALLOW_READ, _read(), "allow"),
    ],
    ids=["allow-refund", "require-approval-refund", "allow-orders-read"],
)
def test_u3_the_minimal_policy_still_decides_in_scope(
    document: dict[str, Any], call: ToolCall, effect: Effect
) -> None:
    # TASK-017: a refund carries its cumulative amount (here the first refund on the
    # order: its own 1 000); orders.read ignores it.
    facts = dataclasses.replace(IN_SCOPE, cumulative_minor=1_000)
    decision = evaluate(parse_policy(document), META, call, facts)
    assert decision == Decision(
        effect, "ONLY_TOOL", "only-tool", META.policy_version_id, META.policy_sha256
    )


@pytest.mark.parametrize("facts", OUT_OF_SCOPE_FACTS, ids=FACT_IDS)
def test_the_guard_runs_before_deny_rules_too(facts: Facts) -> None:
    # The demo policy's deny band matches regardless of scope; the guard still wins, so
    # the reason code never depends on which rules a policy happens to contain.
    document = parse_policy(DEMO_POLICY_DOCUMENT)
    assert evaluate(document, META, _refund(50_000), facts) == _guard_denial()


def test_the_guard_uses_the_same_response_for_every_cause() -> None:
    document = parse_policy(ALLOW_REFUND)
    decisions = {evaluate(document, META, _refund(), facts) for facts in OUT_OF_SCOPE_FACTS}
    assert decisions == {_guard_denial()}


def test_truthy_non_bool_facts_never_pass_the_guard() -> None:
    facts = Facts(subject_in_scope=cast(bool, 1), resource_tenant_matches=cast(bool, 1))
    assert evaluate(parse_policy(ALLOW_REFUND), META, _refund(), facts) == _guard_denial()


def test_evaluate_document_applies_the_guard_to_a_valid_document() -> None:
    meta = PolicyMeta(META.policy_version_id, sha256_hex(ALLOW_REFUND))
    facts = OUT_OF_SCOPE_FACTS[0]
    assert evaluate_document(ALLOW_REFUND, meta, _refund(), facts) == _guard_denial(meta)


def test_an_invalid_document_is_still_policy_invalid_whatever_the_facts() -> None:
    document: dict[str, JsonValue] = {"schema_version": 1, "rules": []}
    decision = evaluate_document(document, META, _refund(), OUT_OF_SCOPE_FACTS[2])
    assert decision.reason_code == "POLICY_INVALID"


# --- U4: the guard's reason code is reserved -----------------------------------------------


def test_u4_resource_out_of_scope_is_a_reserved_reason_code() -> None:
    assert GUARD in SYSTEM_REASON_CODES
    document = _only_tool_is("deny", "refund.create")
    document["rules"][0]["reason_code"] = GUARD
    with pytest.raises(PolicyInvalidError) as excinfo:
        parse_policy(document)
    assert excinfo.value.errors == (("rules.0", "value_error"),)
    meta = PolicyMeta(META.policy_version_id, sha256_hex(document))
    decision = evaluate_document(document, meta, _refund(), IN_SCOPE)
    assert (decision.effect, decision.reason_code, decision.rule_id) == (
        "deny",
        "POLICY_INVALID",
        None,
    )


# --- T4: the scope is re-checked at the linearization point --------------------------------


def _t4(*, subject_in_scope: bool, **overrides: Any) -> object:
    values: dict[str, Any] = {
        "grant": GRANT_ROW,
        "request": REQUEST_ROW,
        "policy_status": "published",
        "order": ORDER_ROW,
        "approval": None,
    }
    values.update(overrides)
    return decide_execution(
        **values,
        subject_in_scope=subject_in_scope,
        authorized_at=AUTHORIZED_AT,
        cumulative_before_minor=0,  # TASK-017: in limit (tests/unit/test_cumulative_limit.py)
        policy=POLICY_ROW,  # TASK-022: tests/unit/test_policy_reevaluation.py
    )


def test_t4_out_of_scope_concludes_revoked_without_effect() -> None:
    assert _t4(subject_in_scope=False) == Conclude(
        ActionState.REVOKED, ReasonCode.RESOURCE_OUT_OF_SCOPE
    )
    assert ReasonCode.RESOURCE_OUT_OF_SCOPE.value == GUARD


def test_t4_in_scope_still_applies_the_refund() -> None:
    assert _t4(subject_in_scope=True) == ApplyRefund(ORDER, 1000, "EUR")


def test_t4_scope_is_checked_before_the_order_and_balance() -> None:
    order = dataclasses.replace(ORDER_ROW, refunded_minor=3000)
    expected = Conclude(ActionState.REVOKED, ReasonCode.RESOURCE_OUT_OF_SCOPE)
    assert _t4(subject_in_scope=False, order=order) == expected
    assert _t4(subject_in_scope=False, order=None) == expected


def test_t4_scope_comes_after_the_grant_integrity_and_policy_checks() -> None:
    used = dataclasses.replace(GRANT_ROW, status=GrantStatus.CONSUMED)
    assert _t4(subject_in_scope=False, grant=used) == Refuse(ReasonCode.GRANT_NOT_USABLE)
    tampered = dataclasses.replace(REQUEST_ROW, args_fingerprint="0" * 64)
    assert _t4(subject_in_scope=False, request=tampered) == Conclude(
        ActionState.FAILED, ReasonCode.INTEGRITY_ERROR
    )
    assert _t4(subject_in_scope=False, policy_status="revoked") == Conclude(
        ActionState.REVOKED, ReasonCode.POLICY_NOT_PUBLISHED
    )


def test_t4_scope_must_be_given_explicitly() -> None:
    # Keyword-only and without a default: a caller cannot forget it (fail closed).
    with pytest.raises(TypeError):
        decide_execution(GRANT_ROW, REQUEST_ROW, "published", ORDER_ROW, None)  # type: ignore[call-arg]


class _ScopeConnection:
    """Answers only the agent-scoped order query; records statements and parameters."""

    def __init__(self, visible: bool) -> None:
        self.visible = visible
        self.calls: list[tuple[object, dict[str, Any]]] = []

    def execute(self, statement: object, params: dict[str, Any]) -> SimpleNamespace:
        self.calls.append((statement, params))
        row = (
            SimpleNamespace(
                id=params["order_id"],
                tenant_id=params["tenant_id"],
                customer_id=uuid.uuid4(),
                total_minor=3000,
                refunded_minor=0,
                currency="EUR",
            )
            if self.visible
            else None
        )
        return SimpleNamespace(one_or_none=lambda: row)


@pytest.mark.parametrize("visible", [True, False])
def test_t4_scope_query_is_the_statement_the_facts_use(visible: bool) -> None:
    connection = _ScopeConnection(visible)
    held = executor_service.subject_in_scope(cast(Connection, connection), REQUEST_ROW)
    assert held is visible
    [(statement, params)] = connection.calls
    assert statement is orders._SELECT_ORDER_FOR_AGENT  # the same object as T1's facts
    assert params == {
        "tenant_id": REQUEST_ROW.tenant_id,
        "order_id": REQUEST_ROW.resource_id,
        "agent_id": REQUEST_ROW.agent_id,
    }


def test_t4_a_request_without_a_resource_is_never_in_scope() -> None:
    connection = _ScopeConnection(True)
    request = dataclasses.replace(REQUEST_ROW, resource_id=None)
    assert executor_service.subject_in_scope(cast(Connection, connection), request) is False
    assert connection.calls == []


# --- T1: the policy is read under the lock (M06) -------------------------------------------

TENANT = uuid.UUID("00000000-0000-4000-8000-00000000000a")
AGENT = Principal(TENANT, "acme", PrincipalType.AGENT, uuid.uuid4(), "support-bot")
VERSION = uuid.UUID("00000000-0000-4000-8000-0000000000b1")
DENY_ALL: dict[str, Any] = {
    "schema_version": 1,
    "rules": [
        {
            "id": "deny-all",
            "effect": "deny",
            "reason_code": "DENY_ALL",
            "conditions": [{"type": "tool_is", "value": "refund.create"}],
        }
    ],
}


class _LockingConnection:
    """Before the lock the published version carries the demo policy; the row read under
    the lock carries DENY_ALL. The decision must be made on the latter."""

    def __init__(self) -> None:
        self.statements: list[object] = []

    def execute(self, statement: object, params: dict[str, Any]) -> SimpleNamespace:
        self.statements.append(statement)
        row: object
        if statement is policies._SELECT_PUBLISHED_POLICY:
            row = SimpleNamespace(
                id=VERSION,
                document_text=json.dumps(DEMO_POLICY_DOCUMENT),
                sha256=sha256_hex(DEMO_POLICY_DOCUMENT),
            )
        elif statement is locks._LOCK_SHARED:
            row = None
        elif statement is locks._LOCK_EXCLUSIVE:  # TASK-017: T1's order lock
            assert params["namespace"] == locks.ORDER_LOCK_NAMESPACE
            row = None
        elif statement is cumulative.T1_CUMULATIVE_BEFORE:  # TASK-017: nothing before it
            row = 0
        elif statement is policies._POLICY_STATUS:
            row = "published"
        elif statement is policies._SELECT_POLICY_CONTENT:
            assert params == {"tenant_id": TENANT, "policy_version_id": VERSION}
            row = SimpleNamespace(document_text=json.dumps(DENY_ALL), sha256=sha256_hex(DENY_ALL))
        elif statement is orders._SELECT_ORDER_FOR_AGENT:
            row = SimpleNamespace(
                id=params["order_id"],
                tenant_id=TENANT,
                customer_id=uuid.uuid4(),
                total_minor=3000,
                refunded_minor=0,
                currency="EUR",
            )
        else:
            raise AssertionError(f"unexpected statement {statement}")
        return SimpleNamespace(
            one_or_none=lambda: row, scalar_one_or_none=lambda: row, scalar_one=lambda: row
        )


def test_t1_decides_on_the_document_and_hash_read_under_the_lock() -> None:
    connection = _LockingConnection()
    decision = decide(cast(Connection, connection), AGENT, _refund())
    assert decision == Decision("deny", "DENY_ALL", "deny-all", VERSION, sha256_hex(DENY_ALL))
    order = connection.statements
    assert order.index(locks._LOCK_SHARED) < order.index(policies._SELECT_POLICY_CONTENT)


def test_t1_selects_only_the_version_id_before_the_lock() -> None:
    sql = str(policies._SELECT_PUBLISHED_POLICY).lower()
    assert "document" not in sql and "sha256" not in sql
    content = str(policies._SELECT_POLICY_CONTENT).lower()
    assert "document" in content and "sha256" in content and ":policy_version_id" in content


# --- credential revocation: a fixed hint, nothing echoed -----------------------------------


@pytest.mark.parametrize(
    "outcome", [keys_cli.RevokeOutcome.REVOKED, keys_cli.RevokeOutcome.ALREADY_REVOKED]
)
def test_key_revoke_prints_the_fixed_authorization_hint(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    outcome: keys_cli.RevokeOutcome,
) -> None:
    monkeypatch.delenv("AGENTGUARD_TEST_HOOKS", raising=False)
    monkeypatch.setattr(keys_cli, "_run", lambda args, settings: outcome)
    prefix = "abcdefghijkl"

    assert keys_cli.main(["revoke", "--prefix", prefix]) == 0

    captured = capsys.readouterr()
    assert captured.out == ""
    lines = captured.err.splitlines()
    assert lines.count(keys_cli.REVOKE_HINT) == 1
    assert prefix not in keys_cli.REVOKE_HINT
    assert "\n" not in keys_cli.REVOKE_HINT
    assert "revoke action" in keys_cli.REVOKE_HINT and "revoke policy" in keys_cli.REVOKE_HINT


def test_key_revoke_of_an_unknown_prefix_prints_no_hint(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.delenv("AGENTGUARD_TEST_HOOKS", raising=False)
    monkeypatch.setattr(keys_cli, "_run", lambda args, settings: keys_cli.RevokeOutcome.NOT_FOUND)
    assert keys_cli.main(["revoke", "--prefix", "abcdefghijkl"]) == 1
    assert keys_cli.REVOKE_HINT not in capsys.readouterr().err
