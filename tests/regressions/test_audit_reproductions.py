"""Regression proof for gate C8 (TASK-021): the external auditor's own reproductions,
with the corrected expectations (`docs/audits/2026-12-08_phase3_audit_result.md` §9).

Each test fails on the audited snapshot `82b59b1` and passes on the remediation. They use
only names that exist, with the same signatures, in both commits (checked with
`git show 82b59b1:<path>`): `parse_policy`, `validate_tool_call`, `evaluate`, `Facts`
(two positional fields), `PolicyMeta`, `readyz`, `database_unavailable`. That is what
lets `scripts/regression-proof` copy this one file into a temporary worktree of
`82b59b1` and run it there unchanged.

No integration marker: these are unit tests and run in `make verify`
(`pytest -m "not integration"`). No database, no network, no file written.

- §9.2 / H03: a valid policy whose only condition is `tool_is` must not authorize a
  resource outside the agent's scope: the mandatory tenant/scope guard denies it
  (TASK-015). On `82b59b1` the effect is `allow`.
- §9.5 / M02: readiness with a probe that raises `SQLAlchemyError("AGSENTINEL_READY")`
  must not put the marker in any log record (TASK-018). On `82b59b1` the traceback
  (`exc_info=True`) carries it.
- §9.6 / M05: the 503 `DATABASE_UNAVAILABLE` body must not claim "Nothing was recorded"
  (TASK-017). On `82b59b1` it does.
"""

import logging
import uuid
from collections.abc import Iterator

import pytest
from sqlalchemy.exc import SQLAlchemyError

from agentguard.api.health import readyz
from agentguard.api.problems import database_unavailable
from agentguard.domain.evaluator import Facts, PolicyMeta, evaluate
from agentguard.domain.policy import parse_policy
from agentguard.domain.tools import validate_tool_call

MARKER = "AGSENTINEL_READY"


# --- §9.2 / H03 ---------------------------------------------------------------------------


def test_h03_a_policy_without_scope_conditions_does_not_authorize_out_of_scope() -> None:
    policy = parse_policy(
        {
            "schema_version": 1,
            "rules": [
                {
                    "id": "only-tool",
                    "effect": "allow",
                    "reason_code": "ALLOW_TOOL",
                    "conditions": [{"type": "tool_is", "value": "refund.create"}],
                }
            ],
        }
    )
    meta = PolicyMeta(uuid.uuid4(), "a" * 64)
    refund_call = validate_tool_call(
        "refund.create",
        1,
        {"order_id": str(uuid.uuid4()), "amount_minor": 5000, "currency": "EUR"},
    )

    # subject_in_scope=False, resource_tenant_matches=True: another customer's order.
    decision = evaluate(policy, meta, refund_call, Facts(False, True))

    assert decision.effect == "deny"
    # The guard, before any rule (not a rule's or another check's deny).
    assert decision.reason_code == "RESOURCE_OUT_OF_SCOPE"
    assert decision.rule_id is None


# --- §9.5 / M02 ---------------------------------------------------------------------------


class _RaisingProbe:
    def ping(self) -> None:
        raise SQLAlchemyError(MARKER)


class _Collect(logging.Handler):
    """Formats every record as a normal handler would, traceback included."""

    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.setFormatter(logging.Formatter("%(levelname)s %(name)s %(message)s"))
        self.lines: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.lines.append(self.format(record))


@pytest.fixture
def health_log() -> Iterator[_Collect]:
    logger = logging.getLogger("agentguard.api.health")
    handler = _Collect()
    saved = (logger.level, logger.disabled)
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    logger.disabled = False
    try:
        yield handler
    finally:
        logger.removeHandler(handler)
        logger.setLevel(saved[0])
        logger.disabled = saved[1]


def test_m02_readiness_failure_keeps_the_exception_text_out_of_the_logs(
    health_log: _Collect,
) -> None:
    response = readyz(_RaisingProbe())

    assert getattr(response, "status_code", None) == 503
    assert health_log.lines  # the failure is logged ...
    for line in health_log.lines:
        assert MARKER not in line  # ... without the exception's text or traceback


# --- §9.6 / M05 ---------------------------------------------------------------------------


def test_m05_the_503_does_not_claim_that_nothing_was_recorded() -> None:
    problem = database_unavailable()

    assert problem.status == 503
    assert b"Nothing was recorded" not in problem.body()
