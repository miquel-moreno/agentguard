"""DB-free tests of the reviewer API (GET /v1/approvals[/{id}], POST …/approve|reject).

Credentials, the approval store and the dispatcher are in-memory fakes, so these tests
pin the HTTP contract: who may call, query/body validation, identical 404s, the mapping
of T2 outcomes to 200/409, that only a fresh approval is dispatched, and that problem
bodies never contain request input. T2 itself and the SQL are covered by the owner-run
integration tests (tests/integration/test_approvals.py).
"""

import dataclasses
import datetime
import json
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from agentguard.api.approvals import (
    DEFAULT_LIMIT,
    ApprovalDispatcher,
    ListQuery,
    approval_body,
    check_review_body,
    get_approval_dispatcher,
    get_approval_store,
    parse_list_query,
    stored_arguments,
)
from agentguard.api.dispatch import Dispatched
from agentguard.api.problems import ProblemError
from agentguard.auth.dependencies import get_credential_store
from agentguard.auth.keys import ApiKey, generate_key, hash_key
from agentguard.auth.principal import Principal, PrincipalType
from agentguard.config import Settings
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ApprovalStatus, ApprovalView, ReviewReason, Verdict
from agentguard.main import create_app
from agentguard.persistence.actions import StoredAction
from agentguard.persistence.approvals import ApprovalPage, ApprovalStore, ReviewOutcome
from agentguard.persistence.credentials import CredentialRecord, CredentialStore
from tests.support import UnusedExecutor

TENANT = uuid.UUID("00000000-0000-4000-8000-0000000000a1")
REVIEWER = Principal(TENANT, "acme", PrincipalType.REVIEWER, uuid.uuid4(), "reviewer-alice")
AGENT = Principal(TENANT, "acme", PrincipalType.AGENT, uuid.uuid4(), "support-bot")
APPROVAL_ID = uuid.UUID("00000000-0000-4000-8000-0000000000f1")
REQUEST_ID = uuid.UUID("00000000-0000-4000-8000-0000000000c1")
POLICY_ID = uuid.UUID("00000000-0000-4000-8000-0000000000d1")
ORDER = "3f1e2d4c-5b6a-4978-8a9b-0c1d2e3f4a5b"
ARGS = f'{{"amount_minor":6000,"currency":"EUR","order_id":"{ORDER}"}}'
CREATED = datetime.datetime(2026, 12, 8, 12, 0, tzinfo=datetime.UTC)
MARKER = "MARKER-9d2b7e"

VIEW = ApprovalView(
    id=APPROVAL_ID,
    status=ApprovalStatus.PENDING,
    created_at=CREATED,
    expires_at=CREATED + datetime.timedelta(minutes=15),
    request_id=REQUEST_ID,
    request_state=ActionState.PENDING_APPROVAL,
    tool_id="refund.create",
    tool_version=1,
    args_canonical=ARGS,
    agent_id=AGENT.principal_id,
    agent_name="support-bot",
    reason_code="REFUND_NEEDS_APPROVAL",
    rule_id="refund-require-approval",
    policy_version_id=POLICY_ID,
)
ACTION = StoredAction(
    id=REQUEST_ID,
    state=ActionState.PENDING_APPROVAL,
    effect="require_approval",
    reason_code="REFUND_NEEDS_APPROVAL",
    rule_id="refund-require-approval",
    policy_version_id=POLICY_ID,
    correlation_id=uuid.uuid4(),
    request_hash="0" * 64,
)
DB_DOWN = OperationalError("SELECT", {}, ConnectionRefusedError("down"))


class FakeCredentials:
    def __init__(self) -> None:
        self.records: dict[str, CredentialRecord] = {}

    def add(self, principal: Principal) -> ApiKey:
        key = generate_key()
        self.records[key.prefix] = CredentialRecord(
            key_hash=hash_key(key), revoked=False, principal_active=True, principal=principal
        )
        return key

    def find_by_prefix(self, prefix: str) -> CredentialRecord | None:
        return self.records.get(prefix)


class FakeApprovals:
    """Visible: VIEW to REVIEWER only. `outcome` is what T2 returns for APPROVAL_ID."""

    def __init__(self) -> None:
        self.page = ApprovalPage((VIEW,), None)
        self.outcome: ReviewOutcome | None = ReviewOutcome(
            APPROVAL_ID,
            ApprovalStatus.APPROVED,
            dataclasses.replace(ACTION, state=ActionState.AUTHORIZED),
            ReviewReason.APPROVED,
        )
        self.list_calls: list[tuple[ApprovalStatus, int, uuid.UUID | None]] = []
        self.reviews: list[tuple[uuid.UUID, Verdict, uuid.UUID]] = []
        self.fail: Exception | None = None

    def list(
        self, reviewer: Principal, status: ApprovalStatus, limit: int, after: uuid.UUID | None
    ) -> ApprovalPage:
        assert reviewer == REVIEWER
        self.list_calls.append((status, limit, after))
        return self.page

    def get(self, reviewer: Principal, approval_id: uuid.UUID) -> ApprovalView | None:
        assert reviewer == REVIEWER
        return VIEW if approval_id == APPROVAL_ID else None

    def review(
        self,
        reviewer: Principal,
        approval_id: uuid.UUID,
        verdict: Verdict,
        correlation_id: uuid.UUID,
    ) -> ReviewOutcome | None:
        assert reviewer == REVIEWER
        self.reviews.append((approval_id, verdict, correlation_id))
        if self.fail is not None:
            raise self.fail
        return self.outcome if approval_id == APPROVAL_ID else None


class FakeDispatcher:
    def __init__(self) -> None:
        self.calls: list[tuple[uuid.UUID, StoredAction]] = []
        self.result = (ActionState.SUCCEEDED, "EXECUTED")

    def run(self, tenant_id: uuid.UUID, action: StoredAction) -> Dispatched:
        self.calls.append((tenant_id, action))
        state, reason = self.result
        return Dispatched(dataclasses.replace(action, state=state), reason)


@pytest.fixture
def credentials() -> FakeCredentials:
    return FakeCredentials()


@pytest.fixture
def approvals() -> FakeApprovals:
    return FakeApprovals()


@pytest.fixture
def dispatcher() -> FakeDispatcher:
    return FakeDispatcher()


@pytest.fixture
def app(
    credentials: FakeCredentials, approvals: FakeApprovals, dispatcher: FakeDispatcher
) -> FastAPI:
    application = create_app(Settings(), executor_client=UnusedExecutor())

    def credential_store() -> CredentialStore:
        return credentials

    def approval_store() -> ApprovalStore:
        return approvals

    def fake_dispatcher() -> ApprovalDispatcher:
        return dispatcher

    application.dependency_overrides[get_credential_store] = credential_store
    application.dependency_overrides[get_approval_store] = approval_store
    application.dependency_overrides[get_approval_dispatcher] = fake_dispatcher
    return application


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def reviewer_key(credentials: FakeCredentials) -> ApiKey:
    return credentials.add(REVIEWER)


@pytest.fixture
def agent_key(credentials: FakeCredentials) -> ApiKey:
    return credentials.add(AGENT)


def _auth(key: ApiKey, **extra: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {key.value}", **extra}


def _approve(client: TestClient, key: ApiKey, approval_id: object = APPROVAL_ID, **kw: Any) -> Any:
    return client.post(f"/v1/approvals/{approval_id}/approve", headers=_auth(key), **kw)


def _reject(client: TestClient, key: ApiKey, approval_id: object = APPROVAL_ID, **kw: Any) -> Any:
    return client.post(f"/v1/approvals/{approval_id}/reject", headers=_auth(key), **kw)


ROUTES = [
    ("GET", "/v1/approvals"),
    ("GET", f"/v1/approvals/{APPROVAL_ID}"),
    ("POST", f"/v1/approvals/{APPROVAL_ID}/approve"),
    ("POST", f"/v1/approvals/{APPROVAL_ID}/reject"),
]


# --- who may call -------------------------------------------------------------------------


@pytest.mark.parametrize(("method", "path"), ROUTES)
def test_agent_keys_are_forbidden(
    client: TestClient,
    agent_key: ApiKey,
    approvals: FakeApprovals,
    dispatcher: FakeDispatcher,
    method: str,
    path: str,
) -> None:
    response = client.request(method, path, headers=_auth(agent_key))

    assert response.status_code == 403
    assert response.headers["content-type"] == "application/problem+json"
    assert approvals.reviews == [] and approvals.list_calls == [] and dispatcher.calls == []


@pytest.mark.parametrize(("method", "path"), ROUTES)
@pytest.mark.parametrize(
    "headers", [{}, {"Authorization": "Bearer ag_nope"}], ids=["missing", "invalid"]
)
def test_missing_or_invalid_keys_are_unauthorized(
    client: TestClient,
    approvals: FakeApprovals,
    method: str,
    path: str,
    headers: dict[str, str],
) -> None:
    response = client.request(method, path, headers=headers)

    assert response.status_code == 401
    assert approvals.reviews == []


# --- reading ------------------------------------------------------------------------------


def test_detail_shows_the_stored_canonical_arguments(
    client: TestClient, reviewer_key: ApiKey
) -> None:
    response = client.get(f"/v1/approvals/{APPROVAL_ID}", headers=_auth(reviewer_key))

    assert response.status_code == 200
    assert response.json() == {
        "id": str(APPROVAL_ID),
        "status": "PENDING",
        "created_at": "2026-12-08T12:00:00+00:00",
        "expires_at": "2026-12-08T12:15:00+00:00",
        "request": {
            "id": str(REQUEST_ID),
            "state": "PENDING_APPROVAL",
            "tool": "refund.create",
            "version": 1,
            "arguments": {"amount_minor": 6000, "currency": "EUR", "order_id": ORDER},
            "agent": {"id": str(AGENT.principal_id), "name": "support-bot"},
            "decision": {
                "reason_code": "REFUND_NEEDS_APPROVAL",
                "rule_id": "refund-require-approval",
                "policy_version_id": str(POLICY_ID),
            },
        },
    }


def test_detail_arguments_are_exactly_the_stored_text() -> None:
    body = approval_body(VIEW)
    request = body["request"]
    assert isinstance(request, dict)
    assert json.dumps(request["arguments"], separators=(",", ":"), sort_keys=True) == ARGS


@pytest.mark.parametrize("stored", ["not json", '{"a":1.5}', '{"a":1,"a":2}'])
def test_unparseable_stored_arguments_are_shown_as_null(stored: str) -> None:
    assert stored_arguments(stored) is None


@pytest.mark.parametrize(
    "approval_id", [uuid.uuid4(), "nope", MARKER, str(APPROVAL_ID).replace("-", "")]
)
def test_unknown_or_malformed_ids_are_one_identical_404(
    client: TestClient, reviewer_key: ApiKey, approval_id: object
) -> None:
    known_missing = client.get(f"/v1/approvals/{uuid.uuid4()}", headers=_auth(reviewer_key))
    response = client.get(f"/v1/approvals/{approval_id}", headers=_auth(reviewer_key))

    assert response.status_code == 404
    assert response.content == known_missing.content
    assert MARKER not in response.text


def test_list_defaults(client: TestClient, reviewer_key: ApiKey, approvals: FakeApprovals) -> None:
    response = client.get("/v1/approvals", headers=_auth(reviewer_key))

    assert response.status_code == 200
    assert response.json() == {"items": [approval_body(VIEW)], "next_cursor": None}
    assert approvals.list_calls == [(ApprovalStatus.PENDING, DEFAULT_LIMIT, None)]


def test_list_passes_status_limit_and_cursor(
    client: TestClient, reviewer_key: ApiKey, approvals: FakeApprovals
) -> None:
    approvals.page = ApprovalPage((VIEW,), APPROVAL_ID)
    after = uuid.uuid4()

    response = client.get(
        "/v1/approvals",
        params={"status": "APPROVED", "limit": "1", "after": str(after)},
        headers=_auth(reviewer_key),
    )

    assert response.json()["next_cursor"] == str(APPROVAL_ID)
    assert approvals.list_calls == [(ApprovalStatus.APPROVED, 1, after)]


@pytest.mark.parametrize(
    ("pairs", "expected"),
    [
        ([], ListQuery(ApprovalStatus.PENDING, 20, None)),
        ([("limit", "1")], ListQuery(ApprovalStatus.PENDING, 1, None)),
        ([("limit", "100")], ListQuery(ApprovalStatus.PENDING, 100, None)),
        ([("status", "REJECTED")], ListQuery(ApprovalStatus.REJECTED, 20, None)),
        (
            [("after", str(APPROVAL_ID).upper())],
            ListQuery(ApprovalStatus.PENDING, 20, APPROVAL_ID),
        ),
    ],
)
def test_parse_list_query(pairs: list[tuple[str, str]], expected: ListQuery) -> None:
    assert parse_list_query(pairs) == expected


@pytest.mark.parametrize(
    "pairs",
    [
        [("limit", "0")],
        [("limit", "101")],
        [("limit", "-1")],
        [("limit", "1e2")],
        [("limit", " 5")],
        [("limit", "")],
        [("limit", "5"), ("limit", "6")],
        [("status", "pending")],
        [("status", MARKER)],
        [("after", MARKER)],
        [("after", "{" + str(APPROVAL_ID) + "}")],
        [(MARKER, "1")],
    ],
)
def test_parse_list_query_rejects(pairs: list[tuple[str, str]]) -> None:
    with pytest.raises(ProblemError) as excinfo:
        parse_list_query(pairs)
    assert excinfo.value.status == 400
    assert MARKER not in excinfo.value.body().decode()


def test_invalid_query_is_a_400_without_echo(client: TestClient, reviewer_key: ApiKey) -> None:
    response = client.get(f"/v1/approvals?limit={MARKER}", headers=_auth(reviewer_key))

    assert response.status_code == 400
    assert response.json()["code"] == "INVALID_QUERY"
    assert MARKER not in response.text


# --- deciding -----------------------------------------------------------------------------


def test_approve_runs_t2_then_dispatches_and_reports_the_final_state(
    client: TestClient,
    reviewer_key: ApiKey,
    approvals: FakeApprovals,
    dispatcher: FakeDispatcher,
) -> None:
    correlation = uuid.uuid4()

    response = client.post(
        f"/v1/approvals/{APPROVAL_ID}/approve",
        headers=_auth(reviewer_key, **{"X-Correlation-Id": str(correlation)}),
    )

    assert response.status_code == 200
    assert response.json() == {
        "approval_id": str(APPROVAL_ID),
        "approval_status": "APPROVED",
        "request_id": str(REQUEST_ID),
        "state": "SUCCEEDED",
        "reason_code": "EXECUTED",
    }
    assert approvals.reviews == [(APPROVAL_ID, Verdict.APPROVE, correlation)]
    [(tenant_id, action)] = dispatcher.calls
    assert (tenant_id, action.id, action.state) == (TENANT, REQUEST_ID, ActionState.AUTHORIZED)
    # The reviewer's own id goes to T2 (audit payload); the header names the request's chain.
    assert response.headers.get_list("X-Correlation-Id") == [str(ACTION.correlation_id)]


@pytest.mark.parametrize(
    "result",
    [
        (ActionState.FAILED, "INSUFFICIENT_REFUNDABLE_BALANCE"),
        (ActionState.EXPIRED, "APPROVAL_EXPIRED"),
        (ActionState.UNKNOWN, "TIMEOUT"),
    ],
)
def test_approve_reports_whatever_execution_ended_in(
    client: TestClient,
    reviewer_key: ApiKey,
    dispatcher: FakeDispatcher,
    result: tuple[ActionState, str],
) -> None:
    dispatcher.result = result

    body = _approve(client, reviewer_key).json()

    assert (body["approval_status"], body["state"], body["reason_code"]) == (
        "APPROVED",
        result[0].value,
        result[1],
    )


def test_reject_never_dispatches(
    client: TestClient,
    reviewer_key: ApiKey,
    approvals: FakeApprovals,
    dispatcher: FakeDispatcher,
) -> None:
    approvals.outcome = ReviewOutcome(
        APPROVAL_ID,
        ApprovalStatus.REJECTED,
        dataclasses.replace(ACTION, state=ActionState.REJECTED),
        ReviewReason.REJECTED,
    )

    response = _reject(client, reviewer_key)

    assert response.status_code == 200
    assert response.json() == {
        "approval_id": str(APPROVAL_ID),
        "approval_status": "REJECTED",
        "request_id": str(REQUEST_ID),
        "state": "REJECTED",
        "reason_code": "REJECTED",
    }
    assert approvals.reviews[0][1] is Verdict.REJECT
    assert dispatcher.calls == []


@pytest.mark.parametrize(
    ("reason", "approval_status", "state"),
    [
        (ReviewReason.APPROVAL_NOT_PENDING, ApprovalStatus.APPROVED, ActionState.SUCCEEDED),
        (ReviewReason.APPROVAL_NOT_PENDING, ApprovalStatus.REJECTED, ActionState.REJECTED),
        (ReviewReason.APPROVAL_EXPIRED, ApprovalStatus.EXPIRED, ActionState.EXPIRED),
        (ReviewReason.POLICY_REVOKED, ApprovalStatus.REVOKED, ActionState.REVOKED),
    ],
)
@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_conflicts_report_the_current_state_and_never_dispatch(
    client: TestClient,
    reviewer_key: ApiKey,
    approvals: FakeApprovals,
    dispatcher: FakeDispatcher,
    reason: ReviewReason,
    approval_status: ApprovalStatus,
    state: ActionState,
    verb: str,
) -> None:
    approvals.outcome = ReviewOutcome(
        APPROVAL_ID, approval_status, dataclasses.replace(ACTION, state=state), reason
    )

    response = client.post(f"/v1/approvals/{APPROVAL_ID}/{verb}", headers=_auth(reviewer_key))

    assert response.status_code == 409
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert (body["code"], body["approval_status"], body["state"]) == (
        reason.value,
        approval_status.value,
        state.value,
    )
    assert dispatcher.calls == []
    assert response.headers["X-Correlation-Id"] == str(ACTION.correlation_id)


@pytest.mark.parametrize("verb", ["approve", "reject"])
@pytest.mark.parametrize("approval_id", [uuid.uuid4(), "nope", MARKER])
def test_deciding_an_invisible_approval_is_the_same_404(
    client: TestClient,
    reviewer_key: ApiKey,
    dispatcher: FakeDispatcher,
    verb: str,
    approval_id: object,
) -> None:
    detail = client.get(f"/v1/approvals/{uuid.uuid4()}", headers=_auth(reviewer_key))
    inbound = str(uuid.uuid4())

    response = client.post(
        f"/v1/approvals/{approval_id}/{verb}",
        headers=_auth(reviewer_key, **{"X-Correlation-Id": inbound}),
    )

    assert response.status_code == 404
    assert response.content == detail.content
    assert dispatcher.calls == []
    assert response.headers["X-Correlation-Id"] == inbound  # nothing about the request


@pytest.mark.parametrize("content", [b"", b"{}", b" {} ", b"{ }"])
def test_empty_body_or_empty_object_is_accepted(
    client: TestClient, reviewer_key: ApiKey, content: bytes
) -> None:
    assert _approve(client, reviewer_key, content=content).status_code == 200


@pytest.mark.parametrize(
    "content",
    [
        b" ",
        b"null",
        b"[]",
        b'{"note": "' + MARKER.encode() + b'"}',
        b'{"approve": true}',
        b"{}{}",
        MARKER.encode(),
        b"{" + b" " * 2000 + b"}",
    ],
)
@pytest.mark.parametrize("verb", ["approve", "reject"])
def test_any_other_body_is_rejected_before_t2(
    client: TestClient,
    reviewer_key: ApiKey,
    approvals: FakeApprovals,
    content: bytes,
    verb: str,
) -> None:
    response = client.post(
        f"/v1/approvals/{APPROVAL_ID}/{verb}", headers=_auth(reviewer_key), content=content
    )

    assert response.status_code == 400
    assert response.json()["code"] == "INVALID_REQUEST"
    assert MARKER not in response.text
    assert approvals.reviews == []


def test_check_review_body() -> None:
    check_review_body(b"")
    check_review_body(b"{}")
    with pytest.raises(ProblemError):
        check_review_body(b'{"a":1}')


@pytest.mark.parametrize("value", ["nope", MARKER, str(APPROVAL_ID).replace("-", "")])
def test_invalid_correlation_id_is_rejected(
    client: TestClient, reviewer_key: ApiKey, approvals: FakeApprovals, value: str
) -> None:
    response = client.post(
        f"/v1/approvals/{APPROVAL_ID}/approve",
        headers=_auth(reviewer_key, **{"X-Correlation-Id": value}),
    )

    assert response.status_code == 400
    assert response.json()["code"] == "CORRELATION_ID_INVALID"
    assert MARKER not in response.text
    assert approvals.reviews == []


def test_database_error_is_503_and_nothing_is_dispatched(
    client: TestClient,
    reviewer_key: ApiKey,
    approvals: FakeApprovals,
    dispatcher: FakeDispatcher,
) -> None:
    approvals.fail = DB_DOWN

    response = _approve(client, reviewer_key)

    assert response.status_code == 503
    assert response.json()["code"] == "DATABASE_UNAVAILABLE"
    assert dispatcher.calls == []
