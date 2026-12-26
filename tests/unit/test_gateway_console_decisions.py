"""The gateway's decision routes for the reviewer console, without a database (TASK-044;
ADR-004 §5 "Review binding", Amendment 1 DR-03 and DR-12, Amendment 6):
`POST /internal/v1/console/approvals/{id}/approve|reject`.

The session store, the read store, the approval store (T2) and the dispatcher are fakes that
record every call, so these tests pin the order of the checks: both credentials (401), the
body (400), the approval's id and its scope (the identical 404), the binding (409
`REVIEW_MISMATCH`: T2 never called, nothing dispatched), and only then T2 with
`channel="console"` and the existing answer. T2 itself, the audit event and the races are in
the owner-run `tests/integration/test_console_decisions.py`."""

import dataclasses
import json
import secrets
import uuid
from typing import Any

import pytest
from fastapi.testclient import TestClient
from httpx import Response
from pydantic import SecretStr

from agentguard.api import approvals as approvals_api
from agentguard.api import console
from agentguard.api.console_bodies import (
    MAX_DECISION_BODY_BYTES,
    DecisionBody,
    parse_decision_body,
)
from agentguard.api.dispatch import Dispatched
from agentguard.api.problems import ProblemError
from agentguard.auth.principal import Principal
from agentguard.config import Settings
from agentguard.domain.actions import ActionState
from agentguard.domain.approvals import ApprovalStatus, ReviewReason, Verdict
from agentguard.domain.audit import Channel
from agentguard.main import create_app
from agentguard.persistence.actions import StoredAction
from agentguard.persistence.approvals import ReviewOutcome
from agentguard.persistence.console_reads import ReviewBinding
from tests.support import UnusedExecutor, capture_all_logs
from tests.unit.test_gateway_console_session import FakeStore

PREFIX = "/internal/v1/console"
APPROVAL_ID = uuid.UUID("00000000-0000-4000-8000-0000000000f1")
REQUEST_ID = uuid.UUID("00000000-0000-4000-8000-0000000000c1")
FINGERPRINT = "ab" * 32
GOOD_BODY = {"request_id": str(REQUEST_ID), "args_fingerprint": FINGERPRINT}
VERBS = {"approve": Verdict.APPROVE, "reject": Verdict.REJECT}
ACTION = StoredAction(
    id=REQUEST_ID,
    state=ActionState.PENDING_APPROVAL,
    effect="require_approval",
    reason_code="REFUND_NEEDS_APPROVAL",
    rule_id="refund-require-approval",
    policy_version_id=uuid.UUID("00000000-0000-4000-8000-0000000000d1"),
    correlation_id=uuid.uuid4(),
    request_hash="0" * 64,
)


def _outcome(verdict: Verdict) -> ReviewOutcome:
    if verdict is Verdict.APPROVE:
        return ReviewOutcome(
            APPROVAL_ID,
            ApprovalStatus.APPROVED,
            dataclasses.replace(ACTION, state=ActionState.AUTHORIZED),
            ReviewReason.APPROVED,
        )
    return ReviewOutcome(
        APPROVAL_ID,
        ApprovalStatus.REJECTED,
        dataclasses.replace(ACTION, state=ActionState.REJECTED),
        ReviewReason.REJECTED,
    )


class FakeReads:
    def __init__(self) -> None:
        self.found: ReviewBinding | None = ReviewBinding(REQUEST_ID, FINGERPRINT)
        self.asked: list[tuple[Principal, uuid.UUID]] = []

    def binding(self, reviewer: Principal, approval_id: uuid.UUID) -> ReviewBinding | None:
        self.asked.append((reviewer, approval_id))
        return self.found if approval_id == APPROVAL_ID else None


class FakeApprovals:
    """T2: records each call with every argument it was given."""

    def __init__(self) -> None:
        self.reviews: list[dict[str, Any]] = []
        self.outcome: ReviewOutcome | None = None

    def review(
        self,
        reviewer: Principal,
        approval_id: uuid.UUID,
        verdict: Verdict,
        correlation_id: uuid.UUID,
        **keywords: object,
    ) -> ReviewOutcome | None:
        self.reviews.append(
            {
                "reviewer": reviewer,
                "approval_id": approval_id,
                "verdict": verdict,
                "correlation_id": correlation_id,
                **keywords,
            }
        )
        return self.outcome if self.outcome is not None else _outcome(verdict)


class FakeDispatcher:
    def __init__(self) -> None:
        self.calls: list[tuple[uuid.UUID, StoredAction]] = []

    def run(self, tenant_id: uuid.UUID, action: StoredAction) -> Dispatched:
        self.calls.append((tenant_id, action))
        return Dispatched(dataclasses.replace(action, state=ActionState.SUCCEEDED), "EXECUTED")


class Caller:
    """The console, with both credentials."""

    def __init__(self) -> None:
        self.sessions, self.reads = FakeStore(), FakeReads()
        self.approvals, self.dispatcher = FakeApprovals(), FakeDispatcher()
        service = secrets.token_urlsafe(32)
        settings = {
            "executor_token": SecretStr(secrets.token_urlsafe(32)),
            "console_token": SecretStr(service),
        }
        app = create_app(Settings.model_validate(settings), executor_client=UnusedExecutor())
        app.dependency_overrides[console.get_console_session_store] = lambda: self.sessions
        app.dependency_overrides[console.get_console_read_store] = lambda: self.reads
        app.dependency_overrides[approvals_api.get_approval_store] = lambda: self.approvals
        app.dependency_overrides[approvals_api.get_approval_dispatcher] = lambda: self.dispatcher
        self.client = TestClient(app)
        self.headers = {
            "Authorization": f"Bearer {service}",
            "X-Console-Session": self.sessions.token,
            "Content-Type": "application/json",
        }

    @property
    def principal(self) -> Principal:
        assert self.sessions.principal is not None
        return self.sessions.principal

    def post(
        self,
        verb: str,
        body: object = None,
        *,
        approval_id: object = APPROVAL_ID,
        raw: bytes | None = None,
        query: str = "",
        **headers: str,
    ) -> Response:
        content = raw if raw is not None else json.dumps(GOOD_BODY if body is None else body)
        return self.client.post(
            f"{PREFIX}/approvals/{approval_id}/{verb}{query}",
            content=content,
            headers={**self.headers, **headers},
        )

    def nothing_done(self) -> bool:
        return self.approvals.reviews == [] and self.dispatcher.calls == []


@pytest.fixture
def caller() -> Caller:
    return Caller()


# --- the body ---------------------------------------------------------------------------------


def test_the_one_good_body() -> None:
    assert parse_decision_body(json.dumps(GOOD_BODY).encode()) == DecisionBody(
        REQUEST_ID, FINGERPRINT
    )
    reordered = f'{{ "args_fingerprint" : "{FINGERPRINT}", "request_id": "{REQUEST_ID}" }}'
    assert parse_decision_body(reordered.encode()) == DecisionBody(REQUEST_ID, FINGERPRINT)


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"{}",
        b"[]",
        b"null",
        b"not json",
        json.dumps({"request_id": str(REQUEST_ID)}).encode(),
        json.dumps({"args_fingerprint": FINGERPRINT}).encode(),
        json.dumps({**GOOD_BODY, "reviewer_id": str(uuid.uuid4())}).encode(),
        json.dumps({**GOOD_BODY, "tenant_id": str(uuid.uuid4())}).encode(),
        json.dumps({**GOOD_BODY, "channel": "console"}).encode(),
        json.dumps({**GOOD_BODY, "reason": "because"}).encode(),
        # Repeated keys, at the top.
        (
            f'{{"request_id":"{REQUEST_ID}","request_id":"{REQUEST_ID}",'
            f'"args_fingerprint":"{FINGERPRINT}"}}'
        ).encode(),
        json.dumps({**GOOD_BODY, "request_id": REQUEST_ID.hex}).encode(),
        json.dumps({**GOOD_BODY, "request_id": f"{{{REQUEST_ID}}}"}).encode(),
        json.dumps({**GOOD_BODY, "request_id": REQUEST_ID.int}).encode(),
        json.dumps({**GOOD_BODY, "request_id": None}).encode(),
        json.dumps({**GOOD_BODY, "args_fingerprint": FINGERPRINT.upper()}).encode(),
        json.dumps({**GOOD_BODY, "args_fingerprint": FINGERPRINT[:-1]}).encode(),
        json.dumps({**GOOD_BODY, "args_fingerprint": FINGERPRINT + "0"}).encode(),
        json.dumps({**GOOD_BODY, "args_fingerprint": ["ab"]}).encode(),
        b'{"request_id":"' + str(REQUEST_ID).encode() + b'","args_fingerprint":NaN}',
        b"\xff\xfe",
        b" " * (MAX_DECISION_BODY_BYTES + 1),
    ],
)
def test_any_other_body_is_the_one_400(raw: bytes) -> None:
    with pytest.raises(ProblemError) as raised:
        parse_decision_body(raw)
    assert raised.value.status == 400
    assert raised.value.extensions["code"] == "INVALID_REQUEST"


# --- the order of the checks ---------------------------------------------------------------


@pytest.mark.parametrize("verb", VERBS)
def test_both_credentials_come_before_anything_else(caller: Caller, verb: str) -> None:
    for raw, approval_id in ((b"nonsense", "x"), (json.dumps(GOOD_BODY).encode(), APPROVAL_ID)):
        answer = caller.post(verb, raw=raw, approval_id=approval_id, Authorization="Bearer nobody")
        assert (answer.status_code, answer.json()["code"]) == (401, "UNAUTHORIZED")
        stranger = secrets.token_urlsafe(32)
        answer = caller.post(
            verb, raw=raw, approval_id=approval_id, **{"X-Console-Session": stranger}
        )
        assert (answer.status_code, answer.json()["code"]) == (401, "SESSION_INVALID")
    assert caller.reads.asked == [] and caller.nothing_done()


@pytest.mark.parametrize("verb", VERBS)
def test_a_bad_body_is_refused_before_the_database_is_asked(caller: Caller, verb: str) -> None:
    for raw in (b"", b"{}", json.dumps({**GOOD_BODY, "reviewer_id": "x"}).encode()):
        answer = caller.post(verb, raw=raw)
        assert (answer.status_code, answer.json()["code"]) == (400, "INVALID_REQUEST")
    long = b'{"request_id":"' + b"x" * MAX_DECISION_BODY_BYTES + b'"}'
    assert caller.post(verb, raw=long).status_code == 400
    assert caller.reads.asked == [] and caller.nothing_done()


@pytest.mark.parametrize("verb", VERBS)
def test_every_not_found_is_one_answer_and_a_malformed_id_reads_nothing(
    caller: Caller, verb: str
) -> None:
    # An id has the one form of the read routes (`parse_id`): hyphenated, either case.
    ids = ("nope", APPROVAL_ID.hex, f"{{{APPROVAL_ID}}}", "x" * 300, uuid.uuid4())
    answers = [caller.post(verb, approval_id=value) for value in ids]
    assert {answer.status_code for answer in answers} == {404}
    assert len({answer.text for answer in answers}) == 1
    assert answers[0].json()["code"] == "NOT_FOUND"
    # Only the well-formed unknown id reached the scoped read.
    assert [approval_id for _, approval_id in caller.reads.asked] == [ids[-1]]
    assert caller.nothing_done()


@pytest.mark.parametrize("verb", VERBS)
def test_an_approval_outside_the_scope_is_the_same_404(caller: Caller, verb: str) -> None:
    unknown = caller.post(verb, approval_id=uuid.uuid4())
    caller.reads.found = None  # another tenant's, or a tool not permitted: the read finds none
    hidden = caller.post(verb)
    assert (hidden.status_code, hidden.text) == (404, unknown.text)
    assert caller.nothing_done()


@pytest.mark.parametrize("verb", VERBS)
@pytest.mark.parametrize(
    "body",
    [
        {**GOOD_BODY, "request_id": str(uuid.UUID(int=REQUEST_ID.int + 1))},
        {**GOOD_BODY, "args_fingerprint": "cd" * 32},
        {"request_id": str(uuid.uuid4()), "args_fingerprint": "00" * 32},
    ],
    ids=["other-request", "other-arguments", "both"],
)
def test_a_mismatch_is_a_409_before_t2(caller: Caller, verb: str, body: dict[str, str]) -> None:
    with capture_all_logs() as logs:
        answer = caller.post(verb, body)
    assert answer.status_code == 409
    assert answer.headers["content-type"] == "application/problem+json"
    assert answer.json()["code"] == "REVIEW_MISMATCH"
    assert body["request_id"] not in answer.text and body["args_fingerprint"] not in answer.text
    assert caller.reads.asked == [(caller.principal, APPROVAL_ID)]
    assert caller.nothing_done()
    assert logs.containing(body["args_fingerprint"], FINGERPRINT, body["request_id"]) == []
    assert len(logs.containing("console decision refused: REVIEW_MISMATCH")) == 1


@pytest.mark.parametrize("verb", VERBS)
def test_a_query_is_refused(caller: Caller, verb: str) -> None:
    answer = caller.post(verb, query="?reviewer=bob")
    assert (answer.status_code, answer.json()["code"]) == (400, "INVALID_QUERY")
    assert caller.nothing_done()


@pytest.mark.parametrize("verb", VERBS)
def test_only_post(caller: Caller, verb: str) -> None:
    for method in ("GET", "PUT", "DELETE", "PATCH"):
        path = f"{PREFIX}/approvals/{APPROVAL_ID}/{verb}"
        assert caller.client.request(method, path, headers=caller.headers).status_code == 405
    assert caller.nothing_done()


# --- T2, with the channel, and the existing answer -----------------------------------------


@pytest.mark.parametrize("verb", VERBS)
def test_a_bound_decision_runs_t2_once_with_the_console_channel(caller: Caller, verb: str) -> None:
    given = uuid.uuid4()
    answer = caller.post(verb, **{"X-Correlation-Id": str(given)})
    assert answer.status_code == 200
    [review] = caller.approvals.reviews
    assert review == {
        "reviewer": caller.principal,  # the session's: never from the body
        "approval_id": APPROVAL_ID,
        "verdict": VERBS[verb],
        "correlation_id": given,  # the console's: `reviewer_correlation_id`
        "channel": Channel.CONSOLE,
    }
    assert Channel.CONSOLE.value == "console"
    body = answer.json()
    assert (body["approval_id"], body["request_id"]) == (str(APPROVAL_ID), str(REQUEST_ID))
    if verb == "approve":
        authorized = _outcome(Verdict.APPROVE).action
        assert caller.dispatcher.calls == [(caller.principal.tenant_id, authorized)]
        assert body["state"] == "SUCCEEDED"
    else:
        assert caller.dispatcher.calls == []
        assert body["state"] == "REJECTED"
    # The request's chain, as the API's own decision routes answer.
    assert answer.headers["X-Correlation-Id"] == str(ACTION.correlation_id)


@pytest.mark.parametrize("verb", VERBS)
@pytest.mark.parametrize(
    ("reason", "status", "state"),
    [
        (ReviewReason.APPROVAL_NOT_PENDING, ApprovalStatus.APPROVED, ActionState.SUCCEEDED),
        (ReviewReason.APPROVAL_NOT_PENDING, ApprovalStatus.REJECTED, ActionState.REJECTED),
        (ReviewReason.APPROVAL_EXPIRED, ApprovalStatus.EXPIRED, ActionState.EXPIRED),
        (ReviewReason.POLICY_REVOKED, ApprovalStatus.REVOKED, ActionState.REVOKED),
    ],
)
def test_t2s_conflicts_are_its_existing_409s(
    caller: Caller,
    verb: str,
    reason: ReviewReason,
    status: ApprovalStatus,
    state: ActionState,
) -> None:
    caller.approvals.outcome = ReviewOutcome(
        APPROVAL_ID, status, dataclasses.replace(ACTION, state=state), reason
    )
    answer = caller.post(verb)
    assert answer.status_code == 409
    assert answer.json()["code"] == reason.value
    assert len(caller.approvals.reviews) == 1 and caller.dispatcher.calls == []


def test_the_reviewer_api_keeps_its_call_without_a_channel(caller: Caller) -> None:
    """DR-12: the API-key path is unchanged. Its T2 call passes no `channel` at all, so its
    audit payload is byte for byte what it was (checked against PostgreSQL in the owner-run
    integration tests)."""
    import inspect

    from agentguard.api.approvals import _review

    source = inspect.getsource(_review)
    assert "store.review(reviewer, parsed, verdict, correlation)" in source
    assert "channel" not in source


@pytest.mark.parametrize("verb", VERBS)
def test_nothing_of_the_decision_is_logged(caller: Caller, verb: str) -> None:
    with capture_all_logs() as logs:
        caller.post(verb)
        caller.post(verb, {**GOOD_BODY, "args_fingerprint": "cd" * 32})
    assert logs.containing(FINGERPRINT, "cd" * 32, caller.sessions.token) == []
