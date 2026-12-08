"""Operator CLI: trace an action request's history from the audit trail (TASK-010).

    python -m agentguard.cli.audit trace --tenant <slug> --request <uuid>
    python -m agentguard.cli.audit trace --tenant <slug> --correlation <uuid>

Prints one JSON object per audit event, in id order, on stdout:
`{"id", "occurred_at", "event_type", "actor_type", "actor_id", "correlation_id",
"payload"}`. With `--request` a final line follows,
`{"request_id", "current_state", "violations": [...]}`, from
`agentguard.domain.audit.verify_chain` over those events and the request's state.

Exit codes: 0 no violations (or `--correlation`, which only lists); 3 violations found;
2 unknown tenant, request or correlation id, or invalid arguments (one fixed message,
nothing about the request printed, no input echoed); 1 database error.

Read-only: one `REPEATABLE READ, READ ONLY` transaction, so the events and the current
state come from the same snapshot. The tenant slug is required and every query filters
by its id, so a trace never mixes tenants. Argument values are not in the trail, so they
cannot be printed. Connects with AGENTGUARD_ADMIN_DATABASE_URL (runs in the `migrate`
container), like the other operator CLIs.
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
from agentguard.domain.audit import AuditRecord, ChainViolation, verify_chain

EXIT_OK = 0
EXIT_DATABASE_ERROR = 1
EXIT_NOT_FOUND = 2
EXIT_VIOLATIONS = 3

NOT_FOUND_MESSAGE = "error: no such tenant, request or correlation id"
DATABASE_ERROR_MESSAGE = "error: the database could not complete the trace"

_READ_ONLY = text("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
_TENANT = text("SELECT id FROM tenants WHERE slug = :slug")
_REQUEST_STATE = text(
    "SELECT state FROM action_requests WHERE tenant_id = :tenant_id AND id = :request_id"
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


def trace_request(connection: Connection, tenant_slug: str, request_id: uuid.UUID) -> Trace | None:
    """The request's events and verdict; None if the tenant or the request (in that
    tenant) does not exist. The caller owns the (read-only) transaction."""
    tenant_id = connection.execute(_TENANT, {"slug": tenant_slug}).scalar_one_or_none()
    if tenant_id is None:
        return None
    state = connection.execute(
        _REQUEST_STATE, {"tenant_id": tenant_id, "request_id": request_id}
    ).scalar_one_or_none()
    if state is None:
        return None
    rows = connection.execute(
        _EVENTS_BY_REQUEST, {"tenant_id": tenant_id, "request_id": str(request_id)}
    ).all()
    events = tuple(_to_event(row) for row in rows)
    current_state = ActionState(state)
    violations = verify_chain([e.record for e in events], current_state)
    return Trace(events, RequestVerdict(request_id, current_state, tuple(violations)))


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
            connection.execute(_READ_ONLY)
            if args.request is not None:
                result = trace_request(connection, str(args.tenant), args.request)
            else:
                result = trace_correlation(connection, str(args.tenant), args.correlation)
    except SQLAlchemyError:
        print(DATABASE_ERROR_MESSAGE, file=sys.stderr)
        return EXIT_DATABASE_ERROR
    if result is None:
        print(NOT_FOUND_MESSAGE, file=sys.stderr)
        return EXIT_NOT_FOUND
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
