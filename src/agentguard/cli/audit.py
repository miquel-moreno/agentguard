"""Operator CLI: trace an action request's history from the audit trail (TASK-010).

    python -m agentguard.cli.audit trace --tenant <slug> --request <uuid>
    python -m agentguard.cli.audit trace --tenant <slug> --correlation <uuid>

Prints one JSON object per audit event, in id order, on stdout:
`{"id", "occurred_at", "event_type", "actor_type", "actor_id", "correlation_id",
"payload"}`.

`--request` verifies. A final line follows, `{"request_id", "current_state",
"violations": [...]}`: the violations of `agentguard.domain.audit.verify_chain` (the
events against the request row: state, agent, tool, effect) followed by those of
`verify_request_evidence` (the events against the stored approval, grant and refund
rows and the request's correlation id, and the refund against the request's arguments)
(TASK-019, TASK-020).

`--correlation` only lists (B02): a correlation id is supplied by the client and may be
shared by several requests, so its events are not one chain. It prints
`CORRELATION_NOTICE` on stderr and never a verdict; verify each request with
`--request`.

Exit codes: 0 no violations (or `--correlation`, which only lists); 3 violations found;
2 unknown tenant, request or correlation id, or invalid arguments (one fixed message,
nothing about the request printed, no input echoed); 1 database error, or the database
refused the auditor role (`ROLE_REFUSED_MESSAGE`; nothing was read).

Read-only: one `REPEATABLE READ, READ ONLY` transaction, so the events and the rows come
from the same snapshot. The tenant slug is required and every query filters by its id,
so a trace never mixes tenants. The request's arguments are read to compare them with
the refund row, never printed; violation details hold field names and fixed text only.
Connects with AGENTGUARD_ADMIN_DATABASE_URL (runs in the `migrate` container) and drops
to `agentguard_auditor` (SELECT on the six tables the trace reads, nothing else; 0013)
as the first statement of its transaction (TASK-020, M07).
"""

import argparse
import json
import sys
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from sqlalchemy import Connection, Engine, Row, text
from sqlalchemy.exc import SQLAlchemyError

from agentguard.cli.startup import refuse_unsafe_test_hooks
from agentguard.config import Settings
from agentguard.db import build_admin_engine
from agentguard.domain.actions import ActionState
from agentguard.domain.audit import (
    ApprovalSnapshot,
    AuditRecord,
    ChainViolation,
    GrantSnapshot,
    RefundSnapshot,
    RequestSnapshot,
    verify_chain,
    verify_request_evidence,
)
from agentguard.persistence.roles import (
    AUDITOR_ROLE,
    ROLE_REFUSED_MESSAGE,
    RoleRefusedError,
    enter_role,
)

EXIT_OK = 0
EXIT_DATABASE_ERROR = 1
EXIT_NOT_FOUND = 2
EXIT_VIOLATIONS = 3

NOT_FOUND_MESSAGE = "error: no such tenant, request or correlation id"
DATABASE_ERROR_MESSAGE = "error: the database could not complete the trace"
CORRELATION_NOTICE = (
    "notice: --correlation lists the tenant's events with this correlation id; "
    "it does not verify them (verify each request with --request)"
)

_READ_ONLY = text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
_TENANT = text("SELECT id FROM tenants WHERE slug = :slug")
_REQUEST = text(
    "SELECT id, agent_id, tool_id, tool_version, effect, state, args_canonical, correlation_id "
    "FROM action_requests WHERE tenant_id = :tenant_id AND id = :request_id"
)
# At most one row each: UNIQUE (action_request_id) on approvals, execution_grants, refunds.
_APPROVAL = text(
    "SELECT id, status FROM approvals "
    "WHERE tenant_id = :tenant_id AND action_request_id = :request_id"
)
_GRANT = text(
    "SELECT id, status FROM execution_grants "
    "WHERE tenant_id = :tenant_id AND action_request_id = :request_id"
)
_REFUND = text(
    "SELECT id, order_id, amount_minor, currency FROM refunds "
    "WHERE tenant_id = :tenant_id AND action_request_id = :request_id"
)
# Served by ix_audit_events_tenant_request / ix_audit_events_tenant_correlation (0008).
# Column lists are written out in each statement (no SQL is assembled from strings).
_EVENTS_BY_REQUEST = text(
    "SELECT id, occurred_at, event_type, actor_type, actor_id, correlation_id, payload "
    "FROM audit_events "
    "WHERE tenant_id = :tenant_id AND payload->>'request_id' = :request_id ORDER BY id"
)
_EVENTS_BY_CORRELATION = text(
    "SELECT id, occurred_at, event_type, actor_type, actor_id, correlation_id, payload "
    "FROM audit_events "
    "WHERE tenant_id = :tenant_id AND correlation_id = :correlation_id ORDER BY id"
)


@dataclass(frozen=True, slots=True)
class TracedEvent:
    record: AuditRecord
    occurred_at: datetime

    def as_json(self) -> dict[str, Any]:
        record = self.record
        return {
            "id": record.id,
            "occurred_at": self.occurred_at.isoformat(),
            "event_type": record.event_type,
            "actor_type": record.actor_type,
            "actor_id": record.actor_id,
            "correlation_id": None if record.correlation_id is None else str(record.correlation_id),
            "payload": dict(record.payload),
        }


@dataclass(frozen=True, slots=True)
class RequestVerdict:
    request_id: uuid.UUID
    current_state: ActionState
    violations: tuple[ChainViolation, ...]

    def as_json(self) -> dict[str, Any]:
        return {
            "request_id": str(self.request_id),
            "current_state": self.current_state.value,
            "violations": [v.as_json() for v in self.violations],
        }


@dataclass(frozen=True, slots=True)
class Trace:
    events: tuple[TracedEvent, ...]
    verdict: RequestVerdict | None  # set for --request only


def _to_event(row: Row[Any]) -> TracedEvent:
    payload = row.payload if isinstance(row.payload, dict) else {}
    record = AuditRecord(
        id=int(row.id),
        event_type=str(row.event_type),
        actor_type=str(row.actor_type),
        actor_id=str(row.actor_id),
        correlation_id=row.correlation_id,
        payload=payload,
    )
    return TracedEvent(record, row.occurred_at)


def _request_rows(
    connection: Connection, tenant_id: uuid.UUID, request_id: uuid.UUID
) -> (
    tuple[RequestSnapshot, ApprovalSnapshot | None, GrantSnapshot | None, RefundSnapshot | None]
    | None
):
    """The request row and its approval, grant and refund rows (None: no such request)."""
    params = {"tenant_id": tenant_id, "request_id": request_id}
    row = connection.execute(_REQUEST, params).one_or_none()
    if row is None:
        return None
    request = RequestSnapshot(
        id=row.id,
        agent_id=row.agent_id,
        tool_id=str(row.tool_id),
        tool_version=int(row.tool_version),
        effect=str(row.effect),
        state=ActionState(row.state),
        args_canonical=str(row.args_canonical),
        correlation_id=row.correlation_id,
    )
    approval_row = connection.execute(_APPROVAL, params).one_or_none()
    grant_row = connection.execute(_GRANT, params).one_or_none()
    refund_row = connection.execute(_REFUND, params).one_or_none()
    approval = (
        None
        if approval_row is None
        else ApprovalSnapshot(approval_row.id, str(approval_row.status))
    )
    grant = None if grant_row is None else GrantSnapshot(grant_row.id, str(grant_row.status))
    refund = (
        None
        if refund_row is None
        else RefundSnapshot(
            id=refund_row.id,
            order_id=refund_row.order_id,
            amount_minor=int(refund_row.amount_minor),
            currency=str(refund_row.currency),
        )
    )
    return request, approval, grant, refund


def trace_request(connection: Connection, tenant_slug: str, request_id: uuid.UUID) -> Trace | None:
    """The request's events and verdict; None if the tenant or the request (in that
    tenant) does not exist. The caller owns the (read-only) transaction.

    The verdict holds `verify_chain`'s violations (events vs the request row) followed by
    `verify_request_evidence`'s (events vs the approval, grant and refund rows)."""
    tenant_id = connection.execute(_TENANT, {"slug": tenant_slug}).scalar_one_or_none()
    if tenant_id is None:
        return None
    rows = _request_rows(connection, tenant_id, request_id)
    if rows is None:
        return None
    request, approval, grant, refund = rows
    event_rows = connection.execute(
        _EVENTS_BY_REQUEST, {"tenant_id": tenant_id, "request_id": str(request_id)}
    ).all()
    events = tuple(_to_event(row) for row in event_rows)
    records = [e.record for e in events]
    violations = [
        *verify_chain(records, request.state, request.chain_context()),
        *verify_request_evidence(request, approval, grant, refund, records),
    ]
    return Trace(events, RequestVerdict(request_id, request.state, tuple(violations)))


def trace_correlation(
    connection: Connection, tenant_slug: str, correlation_id: uuid.UUID
) -> Trace | None:
    """The tenant's events with this correlation id; None if the tenant is unknown or
    there are none."""
    tenant_id = connection.execute(_TENANT, {"slug": tenant_slug}).scalar_one_or_none()
    if tenant_id is None:
        return None
    rows = connection.execute(
        _EVENTS_BY_CORRELATION, {"tenant_id": tenant_id, "correlation_id": correlation_id}
    ).all()
    if not rows:
        return None
    return Trace(tuple(_to_event(row) for row in rows), None)


def render(trace: Trace) -> tuple[list[str], int]:
    """The stdout lines and exit code for a trace."""
    lines = [json.dumps(event.as_json(), separators=(",", ":")) for event in trace.events]
    if trace.verdict is None:
        return lines, EXIT_OK
    lines.append(json.dumps(trace.verdict.as_json(), separators=(",", ":")))
    return lines, EXIT_VIOLATIONS if trace.verdict.violations else EXIT_OK


def _uuid_argument(value: str) -> uuid.UUID:
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a UUID") from None  # no input echoed
    if str(parsed) != value.lower():  # hyphenated form only, like the API
        raise argparse.ArgumentTypeError("must be a UUID")
    return parsed


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="python -m agentguard.cli.audit")
    commands = root.add_subparsers(dest="command", required=True)
    trace = commands.add_parser("trace", help="print a request's or correlation's audit trail")
    trace.add_argument("--tenant", required=True, help="tenant slug")
    target = trace.add_mutually_exclusive_group(required=True)
    target.add_argument("--request", type=_uuid_argument, help="action request id")
    target.add_argument("--correlation", type=_uuid_argument, help="correlation id")
    return root


def run(engine: Engine, args: argparse.Namespace) -> int:
    try:
        with engine.connect() as connection, connection.begin():
            enter_role(connection, AUDITOR_ROLE)  # first statement (TASK-020, M07)
            connection.execute(_READ_ONLY)
            if args.request is not None:
                result = trace_request(connection, str(args.tenant), args.request)
            else:
                result = trace_correlation(connection, str(args.tenant), args.correlation)
    except RoleRefusedError:
        print(ROLE_REFUSED_MESSAGE, file=sys.stderr)
        return EXIT_DATABASE_ERROR
    except SQLAlchemyError:
        print(DATABASE_ERROR_MESSAGE, file=sys.stderr)
        return EXIT_DATABASE_ERROR
    if result is None:
        print(NOT_FOUND_MESSAGE, file=sys.stderr)
        return EXIT_NOT_FOUND
    if result.verdict is None:  # --correlation: stdout stays one JSON event per line
        print(CORRELATION_NOTICE, file=sys.stderr)
    lines, code = render(result)
    for line in lines:
        print(line)
    return code


def main(argv: Sequence[str] | None = None, *, engine: Engine | None = None) -> int:
    """`engine` replaces the admin engine (tests); argparse errors exit with 2."""
    args = parser().parse_args(argv)
    settings = Settings()
    refuse_unsafe_test_hooks(settings)
    if engine is not None:
        return run(engine, args)
    admin = build_admin_engine(settings)
    try:
        return run(admin, args)
    finally:
        admin.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
