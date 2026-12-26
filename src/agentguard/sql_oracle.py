"""The independent SQL oracle O1-O9 (TASK-019, external audit M03; extracted in TASK-032).

Raw SQL over the tables, one tenant at a time. It neither imports nor calls the
verifier, the evidence check, the trace or the audit catalogue, and it imports nothing
from `agentguard` at all (tests/unit/test_oracle_independence.py parses this module and
enforces it), so a defect shared by those and their tests cannot hide here.

Two callers: the integration invariants (`tests/integration/invariants.py`, after every
fault-matrix row, end-to-end scenario and stress iteration) and the owner's demo oracle
(`agentguard.demo.oracle`, run in the `migrate` container after the real-model run,
TASK-032). It lives in the package, not in the tests, only so that the runtime image
carries it; the queries are TASK-019's and TASK-022's, unchanged, and TASK-044's O9.
Their expectations were fixed by the Tech Lead:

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
- O9 an audit event with a `channel` key is a console decision's T2 event (TASK-044,
  DR-12): its value is the string `console`, and it is either `action.approved` /
  `action.rejected` by the reviewer it names, or `action.approval_expired` /
  `action.revoked` by the service `gateway` with a `reviewer_id` (T2's outcome of a
  reviewer's attempt). No other event carries the key.

Each query returns the offending rows' ids (O9: the events'); each message starts with
its invariant's id (`O1` … `O9`).
"""

import uuid
from typing import Any

from sqlalchemy import Connection, text

ORACLE_QUERIES: tuple[tuple[str, str], ...] = (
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
    (
        "O9 a channel key outside a console decision's T2 event, or not 'console'",
        # jsonb comparison: a non-string value differs from to_jsonb('console'::text).
        "SELECT e.id FROM audit_events e WHERE e.tenant_id = :t AND e.payload ? 'channel' "
        "AND ((e.payload -> 'channel') IS DISTINCT FROM to_jsonb('console'::text) "
        "OR NOT ((e.event_type IN ('action.approved', 'action.rejected') "
        "AND e.actor_type = 'reviewer' AND e.actor_id = e.payload ->> 'reviewer_id') "
        "OR (e.event_type IN ('action.approval_expired', 'action.revoked') "
        "AND e.actor_type = 'service' AND e.actor_id = 'gateway' "
        "AND e.payload ? 'reviewer_id')))",
    ),
)


def oracle_violations(connection: Connection, tenant_id: uuid.UUID) -> dict[str, list[Any]]:
    """The oracle's findings for one tenant: invariant -> offending row ids (empty when
    every invariant holds). Takes a connection so a test can run it inside its own
    (rolled-back) transaction and see rows planted there."""
    found: dict[str, list[Any]] = {}
    for message, sql in ORACLE_QUERIES:
        offending = list(connection.execute(text(sql), {"t": tenant_id}).scalars().all())
        if offending:
            found[message] = offending
    return found
