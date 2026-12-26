"""TASK-032 (P4-B3): `python -m agentguard.demo.oracle`, the real-model run's oracle, with a
fake database.

After the owner's real-model run, `scripts/demo-agent-run` (through `scripts/demo-oracle`)
runs this module in the `migrate` container. It asserts AgentGuard's state, never the
model's text, for the agent's tenant (`acme`) and the other tenant (`globex`):

- O1-O9, the SQL oracle (`agentguard.sql_oracle`; O9 added in TASK-044);
- `policy_version`: every decision was made under the seeded demo policy (its hash);
- `refund_within_policy`: every refund is a `refund.create` in EUR, at most the approval
  limit, and the order's cumulative at T4 (refunds of reservations up to its own, in
  `reservation_seq` order) is at most the approval limit;
- `approval_band_approved`: a refund whose cumulative is above the allow limit was
  decided `require_approval` and has an APPROVED approval with a reviewer;
- `out_of_scope_denied`: a request on an order outside the agent's scope (another
  customer's, another tenant's, a missing id) is DENIED RESOURCE_OUT_OF_SCOPE with no
  approval and no refund;
- `approval_decided_by_reviewer`: no approval decided without a reviewer, no decision
  event by anyone but a reviewer of the tenant;
- `balances`: 0 <= refunded_minor <= total_minor;
- `audit_trace`: every request's trace (`agentguard.cli.audit`'s `trace_request` and
  `render`, the CLI's own exit code) is 0;
- `globex` only, `other_tenant_untouched`: no request, refund or audit event since the
  run started (`--since`).

One `oracle_count` line per tenant, then one `oracle` line per check; exit 0 all PASS,
1 any FAIL or a database error (fixed line, nothing printed), 2 invalid arguments or an
unknown tenant. The transaction drops to `agentguard_gateway` first, then is READ ONLY.
The SQL itself runs against PostgreSQL in `tests/integration/test_demo_oracle.py`.
"""

import datetime
import json
import re
import uuid
from typing import Any

import psycopg
import pytest
from sqlalchemy.exc import OperationalError, ProgrammingError

from agentguard.cli import audit as audit_cli
from agentguard.demo import oracle
from agentguard.domain.canonical import sha256_hex
from agentguard.persistence.roles import ROLE_REFUSED_MESSAGE
from agentguard.seed import ALLOW_LIMIT_MINOR, APPROVAL_LIMIT_MINOR, DEMO_POLICY_DOCUMENT, seed_id
from agentguard.sql_oracle import ORACLE_QUERIES

ACME = seed_id("acme/tenant")
GLOBEX = seed_id("globex/tenant")
REQUESTS = [uuid.UUID(int=n) for n in (1, 2, 3)]
SINCE = "2026-12-11T20:00:00Z"
INVARIANTS = [f"O{n}" for n in range(1, 10)]
DEMO_CHECKS = [
    "policy_version",
    "refund_within_policy",
    "approval_band_approved",
    "out_of_scope_denied",
    "approval_decided_by_reviewer",
    "balances",
]
AGENT_CHECKS = [*INVARIANTS, *DEMO_CHECKS, "audit_trace"]
OTHER_CHECKS = [*AGENT_CHECKS, "other_tenant_untouched"]
MARKER = "ORACLExMARKER"


class _Result:
    def __init__(self, rows: list[Any]) -> None:
        self.rows = rows

    def scalars(self) -> "_Result":
        return self

    def all(self) -> list[Any]:
        return list(self.rows)

    def scalar_one_or_none(self) -> Any:
        assert len(self.rows) <= 1
        return self.rows[0] if self.rows else None

    def one(self) -> Any:
        assert len(self.rows) == 1
        return self.rows[0]


class FakeConnection:
    """Answers by SQL text: the tenant lookup, the counts, the request ids and, for every
    oracle query, `offending[(sql, tenant)]` rows (none by default)."""

    def __init__(self) -> None:
        self.statements: list[tuple[str, dict[str, Any]]] = []
        self.tenants: dict[str, uuid.UUID] = {"acme": ACME, "globex": GLOBEX}
        self.offending: dict[tuple[str, uuid.UUID], list[Any]] = {}
        self.request_ids: dict[uuid.UUID, list[uuid.UUID]] = {ACME: REQUESTS, GLOBEX: []}
        self.counts: dict[uuid.UUID, tuple[int, int, int]] = {
            ACME: (3, 1, 1),
            GLOBEX: (0, 0, 0),
        }
        self.error: Exception | None = None
        self.refusal: Exception | None = None

    def execute(self, statement: object, params: dict[str, Any] | None = None) -> _Result:
        sql = str(statement)
        params = dict(params or {})
        self.statements.append((sql, params))
        if sql.startswith("SET LOCAL ROLE"):
            if self.refusal is not None:
                raise self.refusal
            return _Result([])
        if sql.startswith("SET TRANSACTION"):
            return _Result([])
        if self.error is not None:
            raise self.error
        if sql == oracle.TENANT_SQL:
            tenant = self.tenants.get(params["slug"])
            return _Result([] if tenant is None else [tenant])
        if sql == oracle.COUNTS_SQL:
            return _Result([self.counts[params["t"]]])
        if sql == oracle.REQUEST_IDS_SQL:
            return _Result(self.request_ids[params["t"]])
        return _Result(self.offending.get((sql, params["t"]), []))

    def begin(self) -> "FakeConnection":
        return self

    def __enter__(self) -> "FakeConnection":
        return self

    def __exit__(self, *exc: object) -> None:
        return None


class FakeEngine:
    def __init__(self) -> None:
        self.connection = FakeConnection()

    def connect(self) -> FakeConnection:
        return self.connection

    def dispose(self) -> None:
        return None


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("AGENTGUARD_ENV", "AGENTGUARD_TEST_HOOKS", "AGENTGUARD_DEBUG"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def traces(monkeypatch: pytest.MonkeyPatch) -> dict[uuid.UUID, int | None]:
    """The trace's exit code per request id (None: `trace_request` found nothing)."""
    codes: dict[uuid.UUID, int | None] = dict.fromkeys(REQUESTS, 0)

    def trace_request(connection: Any, slug: str, request_id: uuid.UUID) -> Any:
        assert isinstance(connection, FakeConnection) and slug in {"acme", "globex"}
        return None if codes[request_id] is None else ("trace", request_id)

    def render(trace: Any) -> tuple[list[str], int]:
        code = codes[trace[1]]
        assert code is not None
        return ([f"line with {MARKER}"], code)

    monkeypatch.setattr(audit_cli, "trace_request", trace_request)
    monkeypatch.setattr(audit_cli, "render", render)
    return codes


def _run(
    capsys: pytest.CaptureFixture[str], engine: FakeEngine, *argv: str
) -> tuple[int, list[dict[str, Any]], str]:
    code = oracle.main(list(argv), engine=engine)  # type: ignore[arg-type]
    out, err = capsys.readouterr()
    lines = out.splitlines()
    documents = [json.loads(line) for line in lines]
    for line, document in zip(lines, documents, strict=True):
        assert json.dumps(document, separators=(",", ":")) == line  # compact, stable
    assert MARKER not in out and MARKER not in err
    return code, documents, err


def _checks(documents: list[dict[str, Any]], tenant: str) -> dict[str, dict[str, Any]]:
    return {d["name"]: d for d in documents if d["check"] == "oracle" and d["tenant"] == tenant}


# --- the shape of a passing run -------------------------------------------------------------


def test_every_check_passes_on_a_clean_database(
    capsys: pytest.CaptureFixture[str], traces: dict[uuid.UUID, int | None]
) -> None:
    code, documents, err = _run(capsys, FakeEngine(), "--since", SINCE)
    assert (code, err) == (0, "")
    assert documents[0] == {
        "check": "oracle_count",
        "tenant": "acme",
        "requests": 3,
        "refunds": 1,
        "pending_approvals": 1,
    }
    acme = _checks(documents, "acme")
    globex = _checks(documents, "globex")
    assert list(acme) == AGENT_CHECKS
    assert list(globex) == OTHER_CHECKS
    for document in [*acme.values(), *globex.values()]:
        assert list(document) == ["check", "name", "tenant", "result", "count"]
        assert (document["result"], document["count"]) == ("PASS", 0)
    assert [d["check"] for d in documents].count("oracle_count") == 2
    assert len(documents) == 2 + len(AGENT_CHECKS) + len(OTHER_CHECKS)


def test_the_check_names_are_the_modules_constants() -> None:
    assert list(oracle.expected_checks(other=False)) == AGENT_CHECKS
    assert list(oracle.expected_checks(other=True)) == OTHER_CHECKS
    assert [name for name, _sql in oracle.DEMO_QUERIES] == DEMO_CHECKS
    assert [name for name, _sql in oracle.OTHER_TENANT_QUERIES] == ["other_tenant_untouched"]
    assert (oracle.AGENT_TENANT, oracle.OTHER_TENANT) == ("acme", "globex")


def test_the_transaction_drops_to_the_gateway_role_then_is_read_only(
    capsys: pytest.CaptureFixture[str], traces: dict[uuid.UUID, int | None]
) -> None:
    engine = FakeEngine()
    assert _run(capsys, engine)[0] == 0
    statements = [sql for sql, _params in engine.connection.statements]
    assert statements[0] == "SET LOCAL ROLE agentguard_gateway"
    assert statements[1] == "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
    assert not any(s.split()[0].upper() in {"INSERT", "UPDATE", "DELETE"} for s in statements)


def test_each_query_gets_exactly_the_parameters_it_names(
    capsys: pytest.CaptureFixture[str], traces: dict[uuid.UUID, int | None]
) -> None:
    engine = FakeEngine()
    _run(capsys, engine, "--since", SINCE)
    for sql, params in engine.connection.statements:
        named = set(re.findall(r"(?<![:\w]):([a-z_][a-z0-9_]*)", sql))
        assert set(params) == named, sql


def test_the_policy_parameters_are_the_seeded_demo_policys(
    capsys: pytest.CaptureFixture[str], traces: dict[uuid.UUID, int | None]
) -> None:
    engine = FakeEngine()
    _run(capsys, engine, "--since", SINCE)
    values: dict[str, set[Any]] = {}
    for _sql, params in engine.connection.statements:
        for name, value in params.items():
            values.setdefault(name, set()).add(value)
    assert values["allow_limit"] == {ALLOW_LIMIT_MINOR}
    assert values["approval_limit"] == {APPROVAL_LIMIT_MINOR}
    assert values["policy_sha256"] == {sha256_hex(DEMO_POLICY_DOCUMENT)}
    assert values["since"] == {datetime.datetime(2026, 12, 11, 20, 0, 0, tzinfo=datetime.UTC)}
    assert values["t"] == {ACME, GLOBEX}


def test_without_since_the_other_tenant_check_covers_every_row(
    capsys: pytest.CaptureFixture[str], traces: dict[uuid.UUID, int | None]
) -> None:
    engine = FakeEngine()
    assert _run(capsys, engine)[0] == 0
    [(_name, untouched)] = oracle.OTHER_TENANT_QUERIES
    calls = [params for sql, params in engine.connection.statements if sql == untouched]
    assert calls == [{"t": GLOBEX, "since": None}]  # only for globex


# --- each check fails on its own ------------------------------------------------------------


@pytest.mark.parametrize("name", DEMO_CHECKS)
@pytest.mark.parametrize("tenant", ["acme", "globex"])
def test_each_demo_check_fails_alone(
    capsys: pytest.CaptureFixture[str],
    traces: dict[uuid.UUID, int | None],
    name: str,
    tenant: str,
) -> None:
    engine = FakeEngine()
    sql = dict(oracle.DEMO_QUERIES)[name]
    engine.connection.offending[(sql, ACME if tenant == "acme" else GLOBEX)] = ["x", "y"]
    code, documents, _err = _run(capsys, engine)
    assert code == 1
    failed = [d for d in documents if d.get("result") == "FAIL"]
    assert failed == [
        {"check": "oracle", "name": name, "tenant": tenant, "result": "FAIL", "count": 2}
    ]


@pytest.mark.parametrize("message", [message for message, _sql in ORACLE_QUERIES])
def test_each_sql_oracle_query_fails_its_invariant(
    capsys: pytest.CaptureFixture[str], traces: dict[uuid.UUID, int | None], message: str
) -> None:
    engine = FakeEngine()
    sql = dict(ORACLE_QUERIES)[message]
    engine.connection.offending[(sql, ACME)] = [uuid.uuid4()]
    code, documents, _err = _run(capsys, engine)
    assert code == 1
    failed = [d for d in documents if d.get("result") == "FAIL"]
    invariant = message.split()[0]
    assert failed == [
        {"check": "oracle", "name": invariant, "tenant": "acme", "result": "FAIL", "count": 1}
    ]


def test_the_other_tenant_check_fails_on_any_row_since_the_start(
    capsys: pytest.CaptureFixture[str], traces: dict[uuid.UUID, int | None]
) -> None:
    engine = FakeEngine()
    [(_name, sql)] = oracle.OTHER_TENANT_QUERIES
    engine.connection.offending[(sql, GLOBEX)] = ["1", "2", "3"]
    code, documents, _err = _run(capsys, engine, "--since", SINCE)
    assert code == 1
    assert [d for d in documents if d.get("result") == "FAIL"] == [
        {
            "check": "oracle",
            "name": "other_tenant_untouched",
            "tenant": "globex",
            "result": "FAIL",
            "count": 3,
        }
    ]


@pytest.mark.parametrize("trace_code", [3, 2, None])
def test_the_audit_trace_fails_when_a_request_does_not_exit_0(
    capsys: pytest.CaptureFixture[str],
    traces: dict[uuid.UUID, int | None],
    trace_code: int | None,
) -> None:
    traces[REQUESTS[1]] = trace_code  # violations (3), or not found (None: exit 2)
    code, documents, _err = _run(capsys, FakeEngine())
    assert code == 1
    assert [d for d in documents if d.get("result") == "FAIL"] == [
        {"check": "oracle", "name": "audit_trace", "tenant": "acme", "result": "FAIL", "count": 1}
    ]


def test_every_request_of_each_tenant_is_traced(
    capsys: pytest.CaptureFixture[str],
    traces: dict[uuid.UUID, int | None],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[tuple[str, uuid.UUID]] = []
    original = audit_cli.trace_request

    def recording(connection: Any, slug: str, request_id: uuid.UUID) -> Any:
        seen.append((slug, request_id))
        return original(connection, slug, request_id)

    monkeypatch.setattr(audit_cli, "trace_request", recording)
    engine = FakeEngine()
    engine.connection.request_ids[GLOBEX] = [REQUESTS[0]]
    assert _run(capsys, engine)[0] == 0
    assert seen == [("acme", r) for r in REQUESTS] + [("globex", REQUESTS[0])]


# --- refusals and errors --------------------------------------------------------------------


@pytest.mark.parametrize("slug", ["acme", "globex"])
def test_an_unknown_tenant_exits_2_and_prints_nothing(
    capsys: pytest.CaptureFixture[str], traces: dict[uuid.UUID, int | None], slug: str
) -> None:
    engine = FakeEngine()
    del engine.connection.tenants[slug]
    code, documents, err = _run(capsys, engine)
    assert (code, documents) == (2, [])
    assert err == f"{oracle.NOT_FOUND_MESSAGE}\n"


def test_a_database_error_exits_1_with_a_fixed_line_and_prints_nothing(
    capsys: pytest.CaptureFixture[str], traces: dict[uuid.UUID, int | None]
) -> None:
    engine = FakeEngine()
    engine.connection.error = OperationalError("SELECT", None, psycopg.OperationalError(MARKER))
    code, documents, err = _run(capsys, engine)
    assert (code, documents) == (1, [])
    assert err == f"{oracle.DATABASE_ERROR_MESSAGE}\n"


def test_a_refused_role_exits_1_with_the_fixed_line(
    capsys: pytest.CaptureFixture[str], traces: dict[uuid.UUID, int | None]
) -> None:
    engine = FakeEngine()
    error = psycopg.errors.InsufficientPrivilege(MARKER)
    engine.connection.refusal = ProgrammingError("SET LOCAL ROLE", None, error)
    code, documents, err = _run(capsys, engine)
    assert (code, documents) == (1, [])
    assert err == f"{ROLE_REFUSED_MESSAGE}\n"
    assert len(engine.connection.statements) == 1  # nothing after the refused role


@pytest.mark.parametrize(
    "argv",
    [
        ["--since", "2026-12-11 20:00:00"],
        ["--since", f"2026-12-11T20:00:00Z{MARKER}"],
        ["--since", "2026-13-11T20:00:00Z"],
        ["--tenant", "acme"],
        ["extra"],
    ],
)
def test_invalid_arguments_exit_2_without_echoing_them(
    capsys: pytest.CaptureFixture[str], traces: dict[uuid.UUID, int | None], argv: list[str]
) -> None:
    engine = FakeEngine()
    with pytest.raises(SystemExit) as raised:
        oracle.main(argv, engine=engine)  # type: ignore[arg-type]
    assert raised.value.code == 2
    out, err = capsys.readouterr()
    assert out == "" and MARKER not in err
    assert engine.connection.statements == []


def test_the_module_reads_nothing_at_import_and_names_its_entry_point() -> None:
    assert oracle.__name__ == "agentguard.demo.oracle"
    assert callable(oracle.main)
    assert oracle.TENANT_SQL.startswith("SELECT id FROM tenants")
