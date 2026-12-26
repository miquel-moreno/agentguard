"""Global invariants, checked after every fault-matrix row, every end-to-end scenario and
every stress iteration (TASK-013; owner-run: needs PostgreSQL).

For one tenant (tests build isolated tenants, so nothing else can interfere):

1. at most one refund per request;
2. (moved to the oracle, O7);
3. a refund exists only for a SUCCEEDED request;
4. no ISSUED grant on a request in a final state;
5. effectful tools: grant CONSUMED <=> request SUCCEEDED;
6. read-only tools: no grant, ever (TASK-013);
7. every request's audit chain verifies (`agentguard.cli.audit.trace_request`: the same
   `verify_chain` and `verify_request_evidence` the operator runs, TASK-019) against
   the request's row and its approval, grant and refund rows;
8. every stored audit payload of the tenant has its catalogued value shapes
   (`agentguard.domain.audit.validate_payload_values`, TASK-018) and no forbidden key.
   Checked always, also with `chains=False`;
9. the independent SQL oracle (TASK-019, external audit M03), O1-O9 below.

The oracle (`oracle_violations`, `ORACLE_QUERIES`) is raw SQL over the tables. Since
TASK-032 it lives in `agentguard.sql_oracle` (unchanged queries), so that the owner's
demo oracle (`agentguard.demo.oracle`) runs the very same queries in the runtime image;
this module imports it and defines no oracle of its own. It neither imports nor calls
the verifier, the evidence check, the trace or the audit catalogue (a unit test,
tests/unit/test_oracle_independence.py, parses both modules and enforces it), so a
defect shared by those and their tests cannot hide there. Its expectations were fixed
by the Tech Lead:

- O1 `refund.create` SUCCEEDED <=> exactly one refund row (both directions), and no
  refund row for any other tool;
- O2 every refund's order_id, amount_minor and currency equal its request's
  `args_canonical` values;
- O3 effectful SUCCEEDED <=> its grant is CONSUMED; no SUCCEEDED request lacks a grant;
- O4 `require_approval` + SUCCEEDED => its approval is APPROVED;
- O5 every request has exactly one `action.requested` event;
- O6 every SUCCEEDED `refund.create` has exactly one `action.executed` event, whose
  refund_id and grant_id are the refund and grant rows' ids;
- O7 every order's `refunded_minor` equals the sum of its refunds and is
  `<= total_minor` (TASK-013's invariant 2, kept);
- O8 a request T4 concluded `POLICY_STRICTER_AT_EXECUTION` (an `action.failed` event
  with that reason code) is FAILED, has no refund row and no CONSUMED grant (TASK-022,
  second external review R01: the stricter re-evaluation never has an effect);
- O9 an audit event with a `channel` key is a console decision's T2 event, with the value
  `console` and T2's actor (TASK-044, DR-12).

Each query returns the offending rows; the assertion message names the invariant.
"""

import uuid
from typing import Any

from sqlalchemy import Engine, text

from agentguard.cli import audit as audit_cli
from agentguard.domain.audit import forbidden_keys, validate_payload_values
from agentguard.sql_oracle import oracle_violations

__all__ = [
    "assert_global_invariants",
    "assert_payload_values",
    "oracle_violations",
    "payload_violations",
]

_QUERIES: tuple[tuple[str, str], ...] = (
    (
        "more than one refund for a request",
        "SELECT action_request_id FROM refunds WHERE tenant_id = :t "
        "GROUP BY action_request_id HAVING count(*) > 1",
    ),
    (
        "a refund for a request that is not SUCCEEDED",
        "SELECT f.id FROM refunds f JOIN action_requests r "
        "ON r.tenant_id = f.tenant_id AND r.id = f.action_request_id "
        "WHERE f.tenant_id = :t AND r.state <> 'SUCCEEDED'",
    ),
    (
        "an ISSUED grant on a final request",
        "SELECT g.id FROM execution_grants g "
        "JOIN action_requests r ON r.tenant_id = g.tenant_id AND r.id = g.action_request_id "
        "WHERE g.tenant_id = :t AND g.status = 'ISSUED' AND r.state IN "
        "('DENIED', 'REJECTED', 'EXPIRED', 'REVOKED', 'SUCCEEDED', 'FAILED')",
    ),
    (
        "effectful tool: grant CONSUMED <=> request SUCCEEDED violated",
        "SELECT r.id FROM action_requests r "
        "JOIN tool_definitions d ON d.tool_id = r.tool_id AND d.version = r.tool_version "
        "LEFT JOIN execution_grants g ON g.tenant_id = r.tenant_id AND g.action_request_id = r.id "
        "WHERE r.tenant_id = :t AND NOT d.read_only "
        "AND (g.status = 'CONSUMED') IS DISTINCT FROM (r.state = 'SUCCEEDED') "
        "AND (g.id IS NOT NULL OR r.state = 'SUCCEEDED')",
    ),
    (
        "read-only tool with a grant",
        "SELECT g.id FROM execution_grants g "
        "JOIN action_requests r ON r.tenant_id = g.tenant_id AND r.id = g.action_request_id "
        "JOIN tool_definitions d ON d.tool_id = r.tool_id AND d.version = r.tool_version "
        "WHERE g.tenant_id = :t AND d.read_only",
    ),
)


def _rows(admin: Engine, sql: str, **params: Any) -> list[Any]:
    with admin.connect() as connection:
        return list(connection.execute(text(sql), params).all())


def assert_global_invariants(
    admin: Engine, tenant_slug: str, tenant_id: uuid.UUID, *, chains: bool = True
) -> None:
    """Assert every invariant above for the tenant; `chains=False` skips (7) (a test that
    planted rows outside the code paths on purpose). The oracle (9) always runs."""
    for message, sql in _QUERIES:
        offending = _rows(admin, sql, t=tenant_id)
        assert offending == [], f"{message}: {offending}"
    with admin.connect() as connection:
        oracle = oracle_violations(connection, tenant_id)
    assert oracle == {}, f"SQL oracle: {oracle}"
    assert_payload_values(admin, tenant_id)
    if not chains:
        return
    for row in _rows(admin, "SELECT id FROM action_requests WHERE tenant_id = :t", t=tenant_id):
        with admin.connect() as connection:
            trace = audit_cli.trace_request(connection, tenant_slug, row.id)
        assert trace is not None and trace.verdict is not None
        assert trace.verdict.violations == (), f"chain of {row.id}: {trace.verdict.violations}"


_ALL_PAYLOADS = "SELECT id, event_type, payload FROM audit_events"
_TENANT_PAYLOADS = "SELECT id, event_type, payload FROM audit_events WHERE tenant_id = :t"


def payload_violations(admin: Engine, tenant_id: uuid.UUID | None) -> dict[int, list[str]]:
    """Stored audit rows (of one tenant, or all with None) whose payload has a forbidden
    key or a value outside its catalogued shape: row id -> key names and fixed texts."""
    rows = (
        _rows(admin, _ALL_PAYLOADS)
        if tenant_id is None
        else _rows(admin, _TENANT_PAYLOADS, t=tenant_id)
    )
    offending: dict[int, list[str]] = {}
    for row in rows:
        problems = [f"{key}: forbidden key" for key in sorted(forbidden_keys(row.payload))]
        problems.extend(validate_payload_values(row.event_type, row.payload))
        if problems:
            offending[row.id] = problems
    return offending


def assert_payload_values(admin: Engine, tenant_id: uuid.UUID | None) -> None:
    offending = payload_violations(admin, tenant_id)
    assert offending == {}, f"audit payload values outside their shape: {offending}"
