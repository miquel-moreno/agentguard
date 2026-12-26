"""The gateway's read routes for the reviewer console, without a database (TASK-043; ADR-004
§5, Amendment 1 DR-08, Amendment 5): the facts, the cursor, the queries, the statements'
shape, the HTTP contract, and that the console's strict models accept exactly what the
gateway sends. Against PostgreSQL: `tests/integration/test_console_reads.py`."""

import json
import re
import secrets
import uuid
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from pydantic import SecretStr

from agentguard.api import console
from agentguard.api.console_bodies import (
    DEFAULT_LIMIT,
    MAX_LIMIT,
    detail_body,
    overview_body,
    parse_id,
    parse_queue_query,
    queue_body,
)
from agentguard.api.console_cursor import decode_cursor, encode_cursor
from agentguard.api.problems import ProblemError
from agentguard.auth.principal import Principal, PrincipalType
from agentguard.config import Settings
from agentguard.console.gateway import GatewayApproval, GatewayOverview, GatewayQueue
from agentguard.domain.actions import FINAL_STATES, ActionState
from agentguard.domain.approvals import ApprovalStatus
from agentguard.domain.canonical import JsonValue
from agentguard.domain.policy import parse_policy
from agentguard.domain.review_facts import (
    MAX_NAME_CHARACTERS,
    ApprovalScale,
    approval_scale,
    clip_name,
    order_label,
)
from agentguard.main import create_app
from agentguard.persistence import console_reads, cumulative
from agentguard.persistence.approvals import NotAReviewerError
from agentguard.persistence.console_reads import (
    ApprovalDetail,
    CumulativeNow,
    CustomerFacts,
    Decided,
    EngineConsoleReadStore,
    OrderFacts,
    Overview,
    PolicyFacts,
    QueueItem,
    QueuePage,
    QueuePosition,
    RefundAction,
    TimelineEvent,
    outcome_reason,
)
from agentguard.seed import DEMO_POLICY_DOCUMENT
from tests.support import capture_all_logs
from tests.unit.test_gateway_console_session import FakeStore

PREFIX = "/internal/v1/console"
NOW = datetime(2026, 12, 13, 9, 0, 0, 123456, tzinfo=UTC)
TENANT, ORDER = uuid.uuid4(), uuid.UUID("0a1b2c3d-0000-4000-8000-000000000001")
REVIEWER = Principal(TENANT, "acme", PrincipalType.REVIEWER, uuid.uuid4(), "reviewer-alice")
POSITION = QueuePosition(NOW, uuid.uuid4())
KEY = secrets.token_bytes(43)


# --- the policy's scale -------------------------------------------------------------------


def _demo() -> dict[str, Any]:
    copy: dict[str, Any] = json.loads(json.dumps(DEMO_POLICY_DOCUMENT))
    return copy


def _scale(document: dict[str, Any]) -> ApprovalScale | None:
    return approval_scale(parse_policy(document))


def test_the_demo_policy_has_the_scale() -> None:
    assert _scale(_demo()) == ApprovalScale("refund-require-approval", "EUR", 5000, 20000)


def test_the_order_of_the_rules_and_of_the_conditions_does_not_matter() -> None:
    document = _demo()
    document["rules"].reverse()
    for rule in document["rules"]:
        rule["conditions"].reverse()
    assert _scale(document) == _scale(_demo())


def _change_rule(rule_id: str, change: dict[str, Any]) -> dict[str, Any]:
    document = _demo()
    [rule] = [rule for rule in document["rules"] if rule["id"] == rule_id]
    conditions = [c for c in rule["conditions"] if c["type"] != change["type"]]
    rule["conditions"] = conditions if change.get("value") is None else [*conditions, change]
    return document


DENY, APPROVAL, ALLOW = (
    "refund-deny-above-approval-limit",
    "refund-require-approval",
    "refund-allow-small",
)


@pytest.mark.parametrize(
    "document",
    [
        _change_rule(ALLOW, {"type": "amount_lte", "value": 4000}),  # a gap between two bands
        _change_rule(ALLOW, {"type": "amount_lte", "value": 6000}),  # an overlap
        _change_rule(ALLOW, {"type": "amount_lte"}),  # it allows any amount
        _change_rule(ALLOW, {"type": "currency_eq", "value": "USD"}),
        _change_rule(ALLOW, {"type": "currency_eq"}),
        _change_rule(APPROVAL, {"type": "amount_gt"}),
        _change_rule(APPROVAL, {"type": "amount_lte"}),
        _change_rule(APPROVAL, {"type": "currency_eq"}),
        _change_rule(DENY, {"type": "amount_gt", "value": 30000}),
        _change_rule(DENY, {"type": "currency_eq", "value": "USD"}),
        {**_demo(), "rules": _demo()["rules"][1:]},  # no deny rule
        {**_demo(), "rules": [*_demo()["rules"], {**_demo()["rules"][2], "id": "another"}]},
    ],
)
def test_any_other_policy_has_none(document: dict[str, Any]) -> None:
    assert _scale(document) is None


def test_short_texts() -> None:
    assert order_label(ORDER) == "0a1b2c3d"
    assert clip_name("x" * MAX_NAME_CHARACTERS) == "x" * MAX_NAME_CHARACTERS
    cut = clip_name("x" * (MAX_NAME_CHARACTERS + 1))
    assert len(cut) == MAX_NAME_CHARACTERS and cut.endswith("x…")


# --- the cursor ---------------------------------------------------------------------------


def test_a_cursor_comes_back_exactly() -> None:
    for moment in (
        NOW,
        datetime(1969, 12, 31, 23, 59, 59, 999999, tzinfo=UTC),
        datetime(9999, 12, 31, 23, 59, 59, 999999, tzinfo=UTC),
    ):
        position = QueuePosition(moment, uuid.uuid4())
        cursor = encode_cursor(KEY, TENANT, "pending", position)
        assert re.fullmatch(r"[A-Za-z0-9_-]{75}", cursor)
        assert decode_cursor(KEY, TENANT, "pending", cursor) == position


def test_a_cursor_is_good_only_where_it_was_given_out() -> None:
    cursor = encode_cursor(KEY, TENANT, "pending", POSITION)
    assert decode_cursor(KEY, uuid.uuid4(), "pending", cursor) is None
    assert decode_cursor(KEY, TENANT, "decided", cursor) is None
    assert decode_cursor(secrets.token_bytes(43), TENANT, "pending", cursor) is None


def test_no_other_spelling_is_a_cursor() -> None:
    cursor = encode_cursor(KEY, TENANT, "pending", POSITION)
    for index in range(len(cursor)):
        other = "A" if cursor[index] != "A" else "B"
        changed = cursor[:index] + other + cursor[index + 1 :]
        assert decode_cursor(KEY, TENANT, "pending", changed) is None, index
    # The spare bits of the last character: the same bytes, another spelling.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    good = [c for c in alphabet if decode_cursor(KEY, TENANT, "pending", cursor[:-1] + c)]
    assert good == [cursor[-1]]
    for value in ("", cursor[:-1], cursor + "A", cursor + "=", f" {cursor}", f"{cursor}\n"):
        assert decode_cursor(KEY, TENANT, "pending", value) is None


def test_a_cursor_shows_no_tenant() -> None:
    cursor = encode_cursor(KEY, TENANT, "pending", POSITION)
    assert str(TENANT) not in cursor and TENANT.hex not in cursor


# --- queries ------------------------------------------------------------------------------


def test_a_good_query() -> None:
    assert parse_queue_query([]).limit == DEFAULT_LIMIT
    query = parse_queue_query([("status", "pending"), ("limit", str(MAX_LIMIT)), ("after", "x")])
    assert (query.limit, query.cursor) == (MAX_LIMIT, "x")
    assert parse_queue_query([("limit", "1")]).limit == 1


@pytest.mark.parametrize(
    "pairs",
    [
        [("status", "approved")],
        [("status", "PENDING")],
        [("status", "")],
        [("limit", "0")],
        [("limit", "51")],
        [("limit", "100")],
        [("limit", "-1")],
        [("limit", "+5")],
        [("limit", "05")],
        [("limit", "5 ")],
        [("limit", chr(0x665))],  # an Arabic five
        [("limit", "")],
        [("limit", "5"), ("limit", "5")],
        [("after", "x"), ("after", "x")],
        [("tenant", "globex")],
        [("reviewer_id", str(uuid.uuid4()))],
    ],
)
def test_any_other_query_is_refused(pairs: list[tuple[str, str]]) -> None:
    with pytest.raises(ProblemError) as raised:
        parse_queue_query(pairs)
    assert raised.value.status == 400
    assert raised.value.extensions == {"code": "INVALID_QUERY"}


def test_an_id_has_one_form() -> None:
    given = uuid.uuid4()
    assert parse_id(str(given)) == given
    for value in ("", "1", given.hex, f"{{{given}}}", f"urn:uuid:{given}", f"{given}\n"):
        assert parse_id(value) is None


# --- rows to facts ------------------------------------------------------------------------


def test_only_the_stored_arguments_of_a_refund_are_an_action() -> None:
    good = f'{{"amount_minor":6000,"currency":"EUR","order_id":"{ORDER}"}}'
    assert console_reads._refund("refund.create", 1, good) == RefundAction(ORDER, 6000, "EUR")
    for tool, version, arguments in (
        ("refund.create", 2, good),
        ("no.such.tool", 1, good),
        ("orders.read", 1, f'{{"order_id":"{ORDER}"}}'),
        ("refund.create", 1, ""),
        ("refund.create", 1, "null"),
        ("refund.create", 1, good.replace("6000", "-1")),
        ("refund.create", 1, good.replace("6000", "60.5")),
        ("refund.create", 1, good.replace("6000", '"6000"')),
        ("refund.create", 1, good.replace("{", '{"amount_minor":1,', 1)),  # a repeated key
        ("refund.create", 1, good.replace("6000", "6000,\ud800")),
    ):
        assert console_reads._refund(tool, version, arguments) is None, arguments


def test_an_event_is_a_name_of_the_catalogue_and_a_code() -> None:
    def event(name: str, reason: object) -> TimelineEvent:
        row: Any = SimpleNamespace(event_type=name, occurred_at=NOW, reason_code=reason)
        return console_reads._event(row)

    assert event("action.failed", "GRANT_EXPIRED") == TimelineEvent(
        "action.failed", NOW, "GRANT_EXPIRED"
    )
    for name in ("made.up", "<script>", "console_account.created"):  # not of a request
        assert event(name, None).event == "unknown"
    for reason in (None, "", "lower", "A B", "<b>", 7, "A" * 500):
        assert event("action.failed", reason).reason_code is None


def test_the_outcomes_reason_is_the_one_of_the_event_that_led_to_it() -> None:
    events = (
        TimelineEvent("action.requested", NOW, "REFUND_NEEDS_APPROVAL"),
        TimelineEvent("action.failed", NOW, "CUMULATIVE_LIMIT_EXCEEDED"),
        TimelineEvent("action.execution_refused", NOW, "GRANT_NOT_USABLE"),  # later, and no end
    )
    assert outcome_reason(ActionState.FAILED, events) == "CUMULATIVE_LIMIT_EXCEEDED"
    assert outcome_reason(ActionState.SUCCEEDED, events) is None
    for state in set(ActionState) - FINAL_STATES:
        assert outcome_reason(state, events) is None


# --- the statements -----------------------------------------------------------------------

_REQUEST_STATEMENTS = ["_PENDING", "_DECIDED", "_NEEDS_OPERATOR", "_QUEUE", "_DETAIL", "_BINDING"]


@pytest.mark.parametrize("name", _REQUEST_STATEMENTS)
def test_every_statement_that_finds_a_request_has_the_tenant_and_the_tools(name: str) -> None:
    sql = " ".join(str(getattr(console_reads, name)).split())
    assert re.search(r"WHERE (a|r)\.tenant_id = :tenant_id", sql)
    assert re.search(
        r"AND EXISTS \(SELECT 1 FROM reviewer_tool_permissions p "
        r"WHERE p\.tenant_id = (a|r)\.tenant_id AND p\.reviewer_id = :reviewer_id "
        r"AND p\.tool_id = r\.tool_id\)",
        sql,
    )
    # Every join to a table of the tenant's carries the tenant.
    for join in re.findall(r"JOIN \w+ \w+ ON (.*?)(?= LEFT JOIN| JOIN| WHERE)", sql):
        assert re.match(r"\w\.tenant_id = \w\.tenant_id AND ", join), join


def test_no_statement_writes_or_locks() -> None:
    statements = [str(value) for value in vars(console_reads).values() if hasattr(value, "text")]
    assert len(statements) == 10  # TASK-044: the review binding and the decision's channel
    for sql in [*statements, str(cumulative.T4_CUMULATIVE_PARTS)]:
        assert not re.search(r"\b(INSERT|UPDATE|DELETE|MERGE|LOCK|FOR SHARE)\b|;", sql), sql


def test_each_read_starts_with_a_read_only_snapshot() -> None:
    class Stop(Exception):  # noqa: N818 - control flow of the fake
        pass

    seen: list[str] = []

    class Connection:
        def __enter__(self) -> "Connection":
            return self

        def __exit__(self, *_exc: object) -> None: ...

        def execute(self, statement: object, _parameters: object = None) -> None:
            seen.append(str(statement))
            if len(seen) % 2 == 0:
                raise Stop

    engine: Any = SimpleNamespace(connect=Connection)
    store = EngineConsoleReadStore(engine)
    for read in (
        lambda: store.overview(REVIEWER, 60),
        lambda: store.queue(REVIEWER, 20, None),
        lambda: store.detail(REVIEWER, uuid.uuid4()),
    ):
        with pytest.raises(Stop):
            read()
    expected = "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY"
    assert seen[::2] == [expected] * 3


def test_only_a_reviewer_reads() -> None:
    engine: Any = SimpleNamespace()  # never reached
    store = EngineConsoleReadStore(engine)
    agent = replace(REVIEWER, principal_type=PrincipalType.AGENT)
    for read in (
        lambda: store.overview(agent, 60),
        lambda: store.queue(agent, 20, None),
        lambda: store.detail(agent, uuid.uuid4()),
    ):
        with pytest.raises(NotAReviewerError):
            read()


def test_the_parts_are_the_terms_of_t4s_own_statement() -> None:
    """T4's statement is one sum; the console's has its two terms apart. Put together again,
    the text is T4's, so the two cannot drift. The numbers: the integration test."""
    parts = " ".join(str(cumulative.T4_CUMULATIVE_PARTS).split())
    joined = parts.replace("AS bigint) AS refunded_before, CAST( COALESCE", "+ COALESCE")
    joined = joined.replace("AS bigint) AS refunded_before, CAST(COALESCE", "+ COALESCE")
    joined = joined.replace("AS in_flight_before", "AS cumulative_before")
    assert joined == " ".join(str(cumulative.T4_CUMULATIVE_BEFORE).split())


# --- the routes ---------------------------------------------------------------------------

DETAIL = ApprovalDetail(
    approval_id=uuid.uuid4(),
    request_id=uuid.uuid4(),
    args_fingerprint="ab" * 32,
    agent_name="support-bot",
    tool_id="refund.create",
    tool_version=1,
    action=RefundAction(ORDER, 6000, "EUR"),
    customer=CustomerFacts("Ana Ruiz", True),
    order=OrderFacts(25000, 2000, "EUR"),
    policy=PolicyFacts(3, "refund-require-approval", "published", "cd" * 32),
    scale=ApprovalScale("refund-require-approval", "EUR", 5000, 20000),
    reason_code="REFUND_NEEDS_APPROVAL",
    approval_status=ApprovalStatus.APPROVED,
    request_state=ActionState.UNKNOWN,
    requested_at=NOW - timedelta(minutes=1),
    expires_at=NOW + timedelta(minutes=14),
    observed_at=NOW,
    cumulative_at_request_minor=8500,
    cumulative_now=CumulativeNow(2000, 1000, 6000),
    decided=Decided("reviewer-alice", True, NOW),
    outcome_reason_code=None,
    events=(TimelineEvent("action.requested", NOW, None),),
    missing={"decided.channel": "NOT_RECORDED"},
)
ITEM = QueueItem(uuid.uuid4(), uuid.uuid4(), DETAIL.action, "Ana Ruiz", NOW)


class FakeReads:
    def __init__(self) -> None:
        self.asked: list[tuple[object, ...]] = []
        self.next_after: QueuePosition | None = POSITION
        self.found: ApprovalDetail | None = DETAIL

    def overview(self, reviewer: Principal, grace_seconds: int) -> Overview:
        self.asked.append(("overview", reviewer, grace_seconds))
        return Overview(2, {"SUCCEEDED": 3}, 1, NOW)

    def queue(self, reviewer: Principal, limit: int, after: QueuePosition | None) -> QueuePage:
        self.asked.append(("queue", reviewer, limit, after))
        return QueuePage((ITEM,), self.next_after, NOW)

    def detail(self, reviewer: Principal, approval_id: uuid.UUID) -> ApprovalDetail | None:
        self.asked.append(("detail", reviewer, approval_id))
        return self.found


class Caller:
    """The console, with both credentials."""

    def __init__(self) -> None:
        self.sessions, self.reads = FakeStore(), FakeReads()
        service = secrets.token_urlsafe(32)
        settings = {
            "executor_token": SecretStr(secrets.token_urlsafe(32)),
            "console_token": SecretStr(service),
            "reconcile_grace_seconds": 77,
            "approval_ttl_seconds": 2820,  # not the default
        }
        app = create_app(Settings.model_validate(settings))
        app.dependency_overrides[console.get_console_session_store] = lambda: self.sessions
        app.dependency_overrides[console.get_console_read_store] = lambda: self.reads
        self.client = TestClient(app)
        self.headers = {
            "Authorization": f"Bearer {service}",
            "X-Console-Session": self.sessions.token,
        }

    @property
    def principal(self) -> Principal:
        assert self.sessions.principal is not None
        return self.sessions.principal

    def get(self, path: str, **headers: str) -> Response:
        return self.client.get(f"{PREFIX}{path}", headers={**self.headers, **headers})


@pytest.fixture
def caller() -> Caller:
    return Caller()


PATHS = ["/overview", "/approvals", f"/approvals/{DETAIL.approval_id}"]


@pytest.mark.parametrize("path", PATHS)
def test_both_credentials_come_before_anything_else(caller: Caller, path: str) -> None:
    """Also before the query and the id are looked at."""
    for target in (path, f"{path}?x=1"):
        answer = caller.get(target, Authorization="Bearer nobody")
        assert (answer.status_code, answer.json()["code"]) == (401, "UNAUTHORIZED")
        answer = caller.get(target, **{"X-Console-Session": secrets.token_urlsafe(32)})
        assert (answer.status_code, answer.json()["code"]) == (401, "SESSION_INVALID")
    assert caller.reads.asked == []


@pytest.mark.parametrize("path", PATHS)
def test_only_get(caller: Caller, path: str) -> None:
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        answer = caller.client.request(method, f"{PREFIX}{path}", headers=caller.headers)
        assert answer.status_code == 405
    assert caller.reads.asked == []


def test_the_overview(caller: Caller) -> None:
    answer = caller.get("/overview")
    assert answer.status_code == 200
    assert answer.json() == {
        "pending": 2,
        "decided_last_24h": {"SUCCEEDED": 3},
        "needs_operator": 1,
        "observed_at": "2026-12-13T09:00:00.123456+00:00",
    }
    # The reviewer is the session's, and the grace is this gateway's setting.
    assert caller.reads.asked == [("overview", caller.principal, 77)]
    assert caller.get("/overview?tenant=globex").json()["code"] == "INVALID_QUERY"


def test_the_queue_and_its_next_page(caller: Caller) -> None:
    first = caller.get("/approvals").json()
    assert [item["approval_id"] for item in first["items"]] == [str(ITEM.approval_id)]
    caller.reads.next_after = None
    last = caller.get(f"/approvals?status=pending&limit=5&after={first['next_cursor']}").json()
    assert last["next_cursor"] is None
    assert caller.reads.asked == [
        ("queue", caller.principal, DEFAULT_LIMIT, None),
        ("queue", caller.principal, 5, POSITION),
    ]


def test_another_tenants_cursor_is_refused_like_a_forged_one(caller: Caller) -> None:
    cursor = caller.get("/approvals").json()["next_cursor"]
    caller.sessions.principal = replace(caller.principal, tenant_id=uuid.uuid4())
    answers = [caller.get(f"/approvals?after={value}") for value in (cursor, "x", "A" * 75)]
    assert {answer.status_code for answer in answers} == {400}
    assert len({answer.text for answer in answers}) == 1
    assert answers[0].json()["code"] == "INVALID_CURSOR"
    assert len(caller.reads.asked) == 1


def test_one_approval(caller: Caller) -> None:
    body = caller.get(f"/approvals/{DETAIL.approval_id}").json()
    assert caller.reads.asked == [("detail", caller.principal, DETAIL.approval_id)]
    assert body["approval_window_seconds"] == 2820
    assert body["cumulative"]["now"]["total_minor"] == 9000
    assert body["action"]["order_label"] == "0a1b2c3d"


def test_every_not_found_is_one_answer(caller: Caller) -> None:
    caller.reads.found = None
    ids = (str(uuid.uuid4()), "1", uuid.uuid4().hex, "x" * 300)
    answers = [caller.get(f"/approvals/{value}") for value in ids]
    assert {answer.status_code for answer in answers} == {404}
    assert len({answer.text for answer in answers}) == 1
    assert answers[0].json()["code"] == "NOT_FOUND"
    assert len(caller.reads.asked) == 1  # a malformed id asks nothing


def test_nothing_of_a_request_is_logged(caller: Caller) -> None:
    with capture_all_logs() as logs:
        for path in PATHS:
            caller.get(path)
    assert logs.containing("Ana Ruiz", "6000", str(ORDER), caller.sessions.token) == []


# --- the contract with the console --------------------------------------------------------


def _sent(body: dict[str, JsonValue]) -> str:
    return json.dumps(body)


def test_the_consoles_models_accept_what_the_gateway_sends() -> None:
    GatewayOverview.model_validate_json(_sent(overview_body(Overview(0, {}, 0, NOW))))
    cursor = encode_cursor(KEY, TENANT, "pending", POSITION)
    bare = replace(ITEM, action=None, customer_name=None)
    for following in (None, cursor):
        page = queue_body(QueuePage((ITEM, bare), POSITION, NOW), following)
        assert GatewayQueue.model_validate_json(_sent(page)).next_cursor == following
    found = GatewayApproval.model_validate_json(_sent(detail_body(DETAIL, 900)))
    assert found.cumulative.now is not None and found.cumulative.now.total_minor == 9000
    assert found.requested_at == DETAIL.requested_at
    assert found.missing == DETAIL.missing


def test_the_consoles_models_accept_an_approval_without_any_fact() -> None:
    empty = replace(
        DETAIL,
        action=None,
        customer=None,
        order=None,
        policy=None,
        scale=None,
        cumulative_at_request_minor=None,
        cumulative_now=None,
        decided=None,
        events=(),
    )
    body = detail_body(empty, 900)
    found = GatewayApproval.model_validate_json(_sent(body))
    assert (found.cumulative.at_request, found.cumulative.now) == (None, None)
    # A missing number is null, never zero.
    assert body["cumulative"] == {"at_request": None, "now": None}


def test_a_name_at_its_longest_still_fits_the_consoles_model() -> None:
    name = clip_name("ñ" * 1000)
    body = detail_body(replace(DETAIL, customer=CustomerFacts(name, False)), 900)
    found = GatewayApproval.model_validate_json(_sent(body))
    assert found.customer is not None and found.customer.name == name
