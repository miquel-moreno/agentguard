"""TASK-017 (external audit finding M01, gate C4, PO decision C4 = B): the approval and
deny thresholds of `refund.create` see the cumulative amount per order.

    cumulative_minor = orders.refunded_minor(O)
                     + amounts of the OTHER refund.create requests on O in PENDING_APPROVAL,
                       AUTHORIZED, EXECUTING or UNKNOWN
                     + this request's amount_minor

U1: the evaluator compares `cumulative_minor`, not the call's amount (seed policy).
U2: a missing `cumulative_minor` for `refund.create` is deny EVALUATION_ERROR (never a
    fallback to the call's amount); other tools are unaffected.
U3: the T4 re-check (pure part): a current cumulative above the recorded one, or a
    recorded NULL, concludes FAILED CUMULATIVE_LIMIT_EXCEEDED.
Plus DB-free checks of the T1 wiring (order lock after the policy lock, its own
namespace) and of migration 0012's text. Thresholds are the seed's constants by name.
"""

import dataclasses
import importlib.util
import inspect
import logging
import uuid
from pathlib import Path
from types import ModuleType
from typing import Any, cast

import pytest

from agentguard.domain.actions import ActionState
from agentguard.domain.evaluator import Decision, Facts, PolicyMeta, evaluate
from agentguard.domain.execution import (
    ApplyRefund,
    Conclude,
    ReasonCode,
    decide_execution,
)
from agentguard.domain.policy import parse_policy
from agentguard.domain.tools import ToolCall, validate_tool_call
from agentguard.persistence import cumulative, locks
from agentguard.seed import (
    ALLOW_LIMIT_MINOR,
    APPROVAL_LIMIT_MINOR,
    DEMO_POLICY_DOCUMENT,
)
from tests.unit.test_execution_logic import (
    AUTHORIZED_AT,
    GRANT_ROW,
    ORDER,
    ORDER_ROW,
    POLICY_ROW,
    REQUEST_ROW,
)

A = ALLOW_LIMIT_MINOR
P = APPROVAL_LIMIT_MINOR
META = PolicyMeta(uuid.UUID("00000000-0000-4000-8000-000000000017"), "b" * 64)
DEMO = parse_policy(DEMO_POLICY_DOCUMENT)
ORDER_TEXT = "6f1c2a7e-3b4d-4e8f-9a1b-2c3d4e5f6a7b"

ALLOW = ("allow", "REFUND_WITHIN_AUTO_LIMIT", "refund-allow-small")
APPROVAL = ("require_approval", "REFUND_NEEDS_APPROVAL", "refund-require-approval")
DENY = ("deny", "REFUND_ABOVE_APPROVAL_LIMIT", "refund-deny-above-approval-limit")


def refund(amount: int, currency: str = "EUR") -> ToolCall:
    return validate_tool_call(
        "refund.create", 1, {"order_id": ORDER_TEXT, "amount_minor": amount, "currency": currency}
    )


def read_order() -> ToolCall:
    return validate_tool_call("orders.read", 1, {"order_id": ORDER_TEXT})


def facts(cumulative_minor: int | None, *, in_scope: bool = True) -> Facts:
    return Facts(
        subject_in_scope=in_scope,
        resource_tenant_matches=in_scope,
        cumulative_minor=cumulative_minor,
    )


def cumulative_of(refunded: int, in_flight: tuple[int, ...], amount: int) -> int:
    """The contract formula, written out in the test (the code computes it in SQL)."""
    return refunded + sum(in_flight) + amount


def outcome(decision: Decision) -> tuple[str, str, str | None]:
    return decision.effect, decision.reason_code, decision.rule_id


def decide(amount: int, refunded: int = 0, in_flight: tuple[int, ...] = ()) -> tuple[Any, ...]:
    call = refund(amount)
    return outcome(evaluate(DEMO, META, call, facts(cumulative_of(refunded, in_flight, amount))))


# --- U1: the thresholds see the cumulative amount ------------------------------------------


def test_u1_prior_refunds_push_a_small_refund_into_approval() -> None:
    # 2000 alone is far below A; with A - 1000 already refunded the total is A + 1000.
    assert outcome(evaluate(DEMO, META, refund(2000), facts(2000))) == ALLOW
    assert decide(2000, refunded=A - 1000) == APPROVAL


def test_u1_a_first_refund_of_exactly_the_auto_limit_is_allowed() -> None:
    assert decide(A, refunded=0) == ALLOW


def test_u1_cumulative_one_above_the_approval_limit_is_denied() -> None:
    assert decide(1000, refunded=P + 1 - 1000) == DENY
    assert decide(1, refunded=P) == DENY


def test_u1_boundaries_are_exact_on_the_cumulative_amount() -> None:
    assert decide(1, refunded=A - 1) == ALLOW  # cumulative A
    assert decide(1, refunded=A) == APPROVAL  # cumulative A + 1
    assert decide(1, refunded=P - 1) == APPROVAL  # cumulative P
    assert decide(1, refunded=P) == DENY  # cumulative P + 1


def test_u1_in_flight_requests_count() -> None:
    # A pending (or authorized, executing, unknown) request reserves its amount.
    assert decide(1000, in_flight=(A,)) == APPROVAL
    assert decide(1000, in_flight=(A - 1000,)) == ALLOW
    assert decide(1000, refunded=1000, in_flight=(1000, 2000)) == ALLOW  # exactly A
    assert decide(1001, refunded=1000, in_flight=(1000, 2000)) == APPROVAL  # A + 1
    assert decide(501, in_flight=(P - 500,)) == DENY  # P + 1
    assert decide(500, in_flight=(P - 1000, 500)) == APPROVAL  # exactly P


def test_u1_the_deny_rule_has_no_currency_condition_and_sees_the_cumulative_too() -> None:
    call = refund(1, "USD")
    assert outcome(evaluate(DEMO, META, call, facts(P + 1))) == DENY
    assert outcome(evaluate(DEMO, META, call, facts(1))) == ("deny", "NO_MATCHING_RULE", None)


# --- U2: a missing cumulative fact fails closed ----------------------------------------------


def test_u2_refund_without_cumulative_is_an_evaluation_error(
    caplog: pytest.LogCaptureFixture,
) -> None:
    with caplog.at_level(logging.ERROR, logger="agentguard.domain.evaluator"):
        decision = evaluate(DEMO, META, refund(1), facts(None))
    assert decision == Decision(
        "deny", "EVALUATION_ERROR", None, META.policy_version_id, META.policy_sha256
    )
    assert ORDER_TEXT not in caplog.text


def test_u2_missing_cumulative_never_falls_back_to_the_call_amount() -> None:
    # Would be allow on the call amount alone; also under a policy that allows anything.
    anything = parse_policy(
        {
            "schema_version": 1,
            "rules": [
                {
                    "id": "any-refund",
                    "effect": "allow",
                    "reason_code": "ANY_REFUND",
                    "conditions": [
                        {"type": "tool_is", "value": "refund.create"},
                        {"type": "amount_lte", "value": 10_000_000},
                    ],
                }
            ],
        }
    )
    for document in (DEMO, anything):
        assert evaluate(document, META, refund(1), facts(None)).reason_code == "EVALUATION_ERROR"


def test_u2_the_default_facts_have_no_cumulative() -> None:
    plain = Facts(subject_in_scope=True, resource_tenant_matches=True)
    assert plain.cumulative_minor is None
    assert evaluate(DEMO, META, refund(1), plain).reason_code == "EVALUATION_ERROR"


@pytest.mark.parametrize(
    "bad",
    [
        pytest.param(cast(int, True), id="bool"),
        pytest.param(cast(int, "5000"), id="string"),
        pytest.param(999, id="below-the-call-amount"),
        pytest.param(0, id="zero"),
        pytest.param(-1, id="negative"),
    ],
)
def test_u2_an_unusable_cumulative_is_an_evaluation_error(bad: int) -> None:
    assert evaluate(DEMO, META, refund(1000), facts(bad)).reason_code == "EVALUATION_ERROR"


def test_u2_orders_read_is_unaffected_by_a_missing_cumulative() -> None:
    assert outcome(evaluate(DEMO, META, read_order(), facts(None))) == (
        "allow",
        "ORDER_READ_IN_SCOPE",
        "orders-read-in-scope",
    )


def test_u2_the_guard_still_comes_first() -> None:
    out = evaluate(DEMO, META, refund(1), facts(None, in_scope=False))
    assert out.reason_code == "RESOURCE_OUT_OF_SCOPE"


# --- U3: the T4 re-check -----------------------------------------------------------------------

# REQUEST_ROW (tests/unit/test_execution_logic.py) refunds 1000 and recorded 1000: the
# first refund on its order.
EXCEEDED = Conclude(ActionState.FAILED, ReasonCode.CUMULATIVE_LIMIT_EXCEEDED)
REFUND = ApplyRefund(ORDER, 1000, "EUR")


def _t4(*, before: int | None, recorded: int | None = 1000, **overrides: Any) -> object:
    values: dict[str, Any] = {
        "grant": GRANT_ROW,
        "request": dataclasses.replace(REQUEST_ROW, cumulative_minor=recorded),
        "policy_status": "published",
        "order": ORDER_ROW,
        "approval": None,
        "subject_in_scope": True,
    }
    values.update(overrides)
    return decide_execution(
        **values,
        authorized_at=AUTHORIZED_AT,
        cumulative_before_minor=before,
        policy=POLICY_ROW,  # TASK-022: the demo policy, re-evaluated in the allow band
    )


def test_u3_reason_code_value() -> None:
    assert ReasonCode.CUMULATIVE_LIMIT_EXCEEDED.value == "CUMULATIVE_LIMIT_EXCEEDED"


def test_u3_current_above_the_recorded_cumulative_fails_without_effect() -> None:
    assert _t4(before=1) == EXCEEDED
    assert _t4(before=A, recorded=A) == EXCEEDED


def test_u3_equal_or_lower_passes() -> None:
    assert _t4(before=0) == REFUND  # equal: 0 + 1000 == 1000
    assert _t4(before=0, recorded=A) == REFUND  # lower: a prior request failed since T1
    assert _t4(before=A - 1000, recorded=A) == REFUND


def test_u3_a_recorded_null_on_refund_create_fails_closed() -> None:
    assert _t4(before=0, recorded=None) == EXCEEDED


def test_u3_a_missing_current_cumulative_fails_closed() -> None:
    assert _t4(before=None) == EXCEEDED


def test_u3_comes_after_the_scope_check() -> None:
    assert _t4(before=1, subject_in_scope=False) == Conclude(
        ActionState.REVOKED, ReasonCode.RESOURCE_OUT_OF_SCOPE
    )
    assert _t4(before=1, policy_status="revoked") == Conclude(
        ActionState.REVOKED, ReasonCode.POLICY_NOT_PUBLISHED
    )


def test_u3_comes_before_the_balance_check() -> None:
    no_balance = dataclasses.replace(ORDER_ROW, refunded_minor=ORDER_ROW.total_minor)
    assert _t4(before=1, order=no_balance) == EXCEEDED
    assert _t4(before=0, order=no_balance) == Conclude(
        ActionState.FAILED, ReasonCode.INSUFFICIENT_REFUNDABLE_BALANCE
    )


def test_u3_the_current_cumulative_is_keyword_only_without_a_default() -> None:
    parameter = inspect.signature(decide_execution).parameters["cumulative_before_minor"]
    assert parameter.kind is inspect.Parameter.KEYWORD_ONLY
    assert parameter.default is inspect.Parameter.empty


# --- T1 wiring: the order lock and the queries ------------------------------------------------


def test_the_order_lock_has_its_own_namespace() -> None:
    namespaces: set[int] = {locks.ORDER_LOCK_NAMESPACE, locks.POLICY_LOCK_NAMESPACE}
    assert len(namespaces) == 2  # distinct
    assert -(2**31) <= locks.ORDER_LOCK_NAMESPACE < 2**31
    order = uuid.UUID("01020304-0000-4000-8000-000000000000")
    assert locks.order_lock_key(order) == 0x01020304


class _Recorder:
    def __init__(self) -> None:
        self.calls: list[tuple[object, dict[str, Any]]] = []

    def execute(self, statement: object, params: dict[str, Any]) -> Any:
        self.calls.append((statement, params))
        return _Scalar(1234)


class _Scalar:
    def __init__(self, value: int) -> None:
        self._value = value

    def scalar_one(self) -> int:
        return self._value

    def scalar_one_or_none(self) -> int:
        return self._value


def test_t1_takes_an_exclusive_order_lock_in_the_order_namespace() -> None:
    recorder = _Recorder()
    order_id = uuid.uuid4()
    locks.lock_order_exclusive(cast(Any, recorder), order_id)
    [(statement, params)] = recorder.calls
    assert statement is locks._LOCK_EXCLUSIVE
    assert params == {
        "namespace": locks.ORDER_LOCK_NAMESPACE,
        "key": locks.order_lock_key(order_id),
    }


def test_t1_cumulative_query_counts_exactly_the_in_flight_states() -> None:
    recorder = _Recorder()
    tenant_id, order_id = uuid.uuid4(), uuid.uuid4()
    before = cumulative.cumulative_before_t1(cast(Any, recorder), tenant_id, order_id)
    assert before == 1234
    [(statement, params)] = recorder.calls
    assert statement is cumulative.T1_CUMULATIVE_BEFORE
    assert params["tenant_id"] == tenant_id and params["order_id"] == order_id
    assert params["tool_id"] == "refund.create"
    assert sorted(params["states"]) == sorted(
        ["PENDING_APPROVAL", "AUTHORIZED", "EXECUTING", "UNKNOWN"]
    )


def test_t4_cumulative_query_binds_the_request_and_its_order() -> None:
    recorder = _Recorder()
    tenant_id, order_id, request_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    before = cumulative.cumulative_before_t4(cast(Any, recorder), tenant_id, order_id, request_id)
    assert before == 1234
    [(statement, params)] = recorder.calls
    assert statement is cumulative.T4_CUMULATIVE_BEFORE
    assert (params["tenant_id"], params["order_id"], params["request_id"]) == (
        tenant_id,
        order_id,
        request_id,
    )
    assert sorted(params["states"]) == sorted(cumulative.IN_FLIGHT_STATES)


def test_in_flight_states_are_exactly_the_contract() -> None:
    assert frozenset(cumulative.IN_FLIGHT_STATES) == {
        ActionState.PENDING_APPROVAL.value,
        ActionState.AUTHORIZED.value,
        ActionState.EXECUTING.value,
        ActionState.UNKNOWN.value,
    }


# --- migration 0012 (text only; the database round trip is owner-run) --------------------------

_MIGRATION = Path(__file__).resolve().parents[2] / "migrations/versions/0012_cumulative_minor.py"


def _load_migration() -> ModuleType:
    spec = importlib.util.spec_from_file_location("migration_0012", _MIGRATION)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_migration_0012_revision_and_parent() -> None:
    module = _load_migration()
    assert module.revision == "0012_cumulative_minor"
    assert len(module.revision) <= 32
    assert module.down_revision == "0011_policy_lifecycle"


def test_migration_0012_grants_no_update_on_the_new_column() -> None:
    source = _MIGRATION.read_text(encoding="utf-8")
    assert "GRANT UPDATE" not in source.upper().replace("  ", " ")
