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
9. the independent SQL oracle (TASK-019, external audit M03), O1-O7 below.

The oracle (`oracle_violations`, `_ORACLE_QUERIES`) is raw SQL over the tables. It
neither imports nor calls the verifier, the evidence check, the trace or the audit
catalogue (a unit test, tests/unit/test_oracle_independence.py, parses this module and
enforces it), so a defect shared by those and their tests cannot hide here. Its
expectations were fixed by the Tech Lead:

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
  second external review R01: the stricter re-evaluation never has an effect).

Each query returns the offending rows; the assertion message names the invariant.
"""

import uuid
from typing import Any

from sqlalchemy import Connection, Engine, text

from agentguard.cli import audit as audit_cli
from agentguard.domain.audit import forbidden_keys, validate_payload_values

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


# --- the independent SQL oracle (TASK-019) ------------------------------------------------

_ORACLE_QUERIES: tuple[tuple[str, str], ...] = (
    (
        "O1 refund.create: SUCCEEDED <=> exactly one refund row",
        "SELECT r.id FROM action_requests r "
        "WHERE r.tenant_id = :t AND r.tool_id = 'refund.create' "
        "AND (r.state = 'SUCCEEDED') <> ((SELECT count(*) FROM refunds f "
        "WHERE f.tenant_id = r.tenant_id AND f.action_request_id = r.id) = 1)",
    ),
    (
        "O1 a refund row for a request of another tool",
        "SELECT f.id FROM refunds f JOIN action_requests r "
        "ON r.tenant_id = f.tenant_id AND r.id = f.action_request_id "
        "WHERE f.tenant_id = :t AND r.tool_id <> 'refund.create'",
    ),
    (
        "O2 a refund whose order_id, amount_minor or currency differs from its arguments",
        # jsonb comparison: no cast that could fail on a malformed value.
        "SELECT f.id FROM refunds f JOIN action_requests r "
        "ON r.tenant_id = f.tenant_id AND r.id = f.action_request_id "
        "WHERE f.tenant_id = :t AND ("
        "(r.args_canonical::jsonb -> 'order_id') IS DISTINCT FROM to_jsonb(f.order_id::text) "
        "OR (r.args_canonical::jsonb -> 'amount_minor') IS DISTINCT FROM to_jsonb(f.amount_minor) "
        "OR (r.args_canonical::jsonb -> 'currency') IS DISTINCT FROM to_jsonb(f.currency::text))",
    ),
    (
        "O3 an effectful SUCCEEDED request whose grant is missing or not CONSUMED",
        "SELECT r.id FROM action_requests r "
        "JOIN tool_definitions d ON d.tool_id = r.tool_id AND d.version = r.tool_version "
        "LEFT JOIN execution_grants g ON g.tenant_id = r.tenant_id AND g.action_request_id = r.id "
        "WHERE r.tenant_id = :t AND NOT d.read_only AND r.state = 'SUCCEEDED' "
        "AND g.status IS DISTINCT FROM 'CONSUMED'",
    ),
    (
        "O3 a CONSUMED grant on a request that is not SUCCEEDED",
        "SELECT g.id FROM execution_grants g JOIN action_requests r "
        "ON r.tenant_id = g.tenant_id AND r.id = g.action_request_id "
        "WHERE g.tenant_id = :t AND g.status = 'CONSUMED' AND r.state <> 'SUCCEEDED'",
    ),
    (
        "O4 a SUCCEEDED require_approval request without an APPROVED approval",
        "SELECT r.id FROM action_requests r "
        "LEFT JOIN approvals a ON a.tenant_id = r.tenant_id AND a.action_request_id = r.id "
        "WHERE r.tenant_id = :t AND r.effect = 'require_approval' AND r.state = 'SUCCEEDED' "
        "AND a.status IS DISTINCT FROM 'APPROVED'",
    ),
    (
        "O5 a request without exactly one action.requested event",
        "SELECT r.id FROM action_requests r WHERE r.tenant_id = :t "
        "AND (SELECT count(*) FROM audit_events e WHERE e.tenant_id = r.tenant_id "
        "AND e.event_type = 'action.requested' AND e.payload ->> 'request_id' = r.id::text) <> 1",
    ),
    (
        "O6 a SUCCEEDED refund.create without exactly one action.executed naming its rows",
        "SELECT r.id FROM action_requests r "
        "WHERE r.tenant_id = :t AND r.tool_id = 'refund.create' AND r.state = 'SUCCEEDED' "
        "AND ((SELECT count(*) FROM audit_events e WHERE e.tenant_id = r.tenant_id "
        "AND e.event_type = 'action.executed' AND e.payload ->> 'request_id' = r.id::text) <> 1 "
        "OR NOT EXISTS (SELECT 1 FROM audit_events e "
        "JOIN refunds f ON f.tenant_id = r.tenant_id AND f.action_request_id = r.id "
        "JOIN execution_grants g ON g.tenant_id = r.tenant_id AND g.action_request_id = r.id "
        "WHERE e.tenant_id = r.tenant_id AND e.event_type = 'action.executed' "
        "AND e.payload ->> 'request_id' = r.id::text "
        "AND e.payload ->> 'refund_id' = f.id::text "
        "AND e.payload ->> 'grant_id' = g.id::text))",
    ),
    (
        "O7 refunded_minor differs from the sum of refunds or exceeds the total",
        "SELECT o.id FROM orders o WHERE o.tenant_id = :t AND ("
        "o.refunded_minor <> (SELECT COALESCE(sum(f.amount_minor), 0) FROM refunds f "
        "WHERE f.tenant_id = o.tenant_id AND f.order_id = o.id) "
        "OR o.refunded_minor > o.total_minor)",
    ),
    (
        "O8 a request failed POLICY_STRICTER_AT_EXECUTION that is not FAILED or has an effect",
        "SELECT r.id FROM action_requests r WHERE r.tenant_id = :t "
        "AND EXISTS (SELECT 1 FROM audit_events e WHERE e.tenant_id = r.tenant_id "
        "AND e.event_type = 'action.failed' AND e.payload ->> 'request_id' = r.id::text "
        "AND e.payload ->> 'reason_code' = 'POLICY_STRICTER_AT_EXECUTION') "
        "AND (r.state <> 'FAILED' "
        "OR EXISTS (SELECT 1 FROM refunds f "
        "WHERE f.tenant_id = r.tenant_id AND f.action_request_id = r.id) "
        "OR EXISTS (SELECT 1 FROM execution_grants g WHERE g.tenant_id = r.tenant_id "
        "AND g.action_request_id = r.id AND g.status = 'CONSUMED'))",
    ),
)


def oracle_violations(connection: Connection, tenant_id: uuid.UUID) -> dict[str, list[Any]]:
    """The oracle's findings for one tenant: invariant -> offending row ids (empty when
    every invariant holds). Takes a connection so a test can run it inside its own
    (rolled-back) transaction and see rows planted there."""
    found: dict[str, list[Any]] = {}
    for message, sql in _ORACLE_QUERIES:
        offending = list(connection.execute(text(sql), {"t": tenant_id}).scalars().all())
        if offending:
            found[message] = offending
    return found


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
