"""DB-free tests of POST /v1/actions and GET /v1/actions/{id}.

Credentials and the action store are replaced by in-memory fakes, so these tests pin the
HTTP contract: header and body validation, status codes, response mapping and problem
bodies (which must never contain request input). Transaction T1 and the SQL are covered
by the owner-run integration tests (tests/integration/test_actions.py).
"""

import dataclasses
import json
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy.exc import OperationalError

from agentguard.api.actions import (
    MAX_ACTION_BODY_BYTES,
    Submission,
    SubmissionError,
    action_body,
    get_action_store,
    get_dispatcher,
    parse_submission,
)
from agentguard.api.dispatch import ActionDispatcher
from agentguard.auth.dependencies import get_credential_store
from agentguard.auth.keys import ApiKey, generate_key, hash_key
from agentguard.auth.principal import Principal, PrincipalType
from agentguard.config import Settings
from agentguard.domain.actions import ActionState, normalized_args, request_hash
from agentguard.domain.strict_json import StrictJsonError, StrictJsonErrorCode
from agentguard.domain.tools import ArgError, ToolCall
from agentguard.main import create_app
from agentguard.persistence.actions import (
    ActionStore,
    IdempotencyConflictError,
    StoredAction,
    SubmitResult,
)
from agentguard.persistence.credentials import CredentialRecord, CredentialStore
from tests.support import UnusedExecutor

TENANT_A = uuid.UUID("00000000-0000-4000-8000-0000000000a1")
TENANT_B = uuid.UUID("00000000-0000-4000-8000-0000000000b1")
AGENT = Principal(TENANT_A, "acme", PrincipalType.AGENT, uuid.uuid4(), "support-bot")
OTHER_AGENT = Principal(TENANT_A, "acme", PrincipalType.AGENT, uuid.uuid4(), "other-bot")
FOREIGN_AGENT = Principal(TENANT_B, "globex", PrincipalType.AGENT, uuid.uuid4(), "support-bot")
REVIEWER = Principal(TENANT_A, "acme", PrincipalType.REVIEWER, uuid.uuid4(), "reviewer-alice")
POLICY_ID = uuid.UUID("00000000-0000-4000-8000-0000000000c1")
ORDER = "3f1e2d4c-5b6a-4978-8a9b-0c1d2e3f4a5b"
MARKER = "MARKER-9d2b7e"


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


class FakeActions:
    """In-memory T1: replay on same key + hash, conflict on a different hash."""

    def __init__(self) -> None:
        self.rows: dict[tuple[uuid.UUID, uuid.UUID, str], tuple[Principal, StoredAction]] = {}
        self.calls: list[tuple[Principal, ToolCall, str, uuid.UUID]] = []
        self.fail: Exception | None = None
        self.decision: tuple[ActionState, Any] = (ActionState.AUTHORIZED, "allow")

    def submit(
        self, principal: Principal, call: ToolCall, idempotency_key: str, correlation_id: uuid.UUID
    ) -> SubmitResult:
        self.calls.append((principal, call, idempotency_key, correlation_id))
        if self.fail is not None:
            raise self.fail
        expected = request_hash(call.tool_id, call.version, normalized_args(call))
        slot = (principal.tenant_id, principal.principal_id, idempotency_key)
        if slot in self.rows:
            existing = self.rows[slot][1]
            if existing.request_hash != expected:
                raise IdempotencyConflictError
            return SubmitResult(existing, created=False)
        state, effect = self.decision
        action = StoredAction(
            id=uuid.uuid4(),
            state=state,
            effect=effect,
            reason_code="REFUND_WITHIN_AUTO_LIMIT",
            rule_id="refund-allow-small",
            policy_version_id=POLICY_ID,
            correlation_id=correlation_id,
            request_hash=expected,
        )
        self.rows[slot] = (principal, action)
        return SubmitResult(action, created=True)

    def get(self, principal: Principal, action_id: uuid.UUID) -> StoredAction | None:
        if self.fail is not None:
            raise self.fail
        for owner, action in self.rows.values():
            if (
                action.id == action_id
                and owner.tenant_id == principal.tenant_id
                and owner.principal_id == principal.principal_id
            ):
                return action
        return None


class FakeDispatcher:
    """Stands in for T3 + the executor: records calls and moves the stored request to
    `outcome`, as the database would."""

    def __init__(self, actions: FakeActions) -> None:
        self.actions = actions
        self.calls: list[tuple[uuid.UUID, uuid.UUID]] = []
        self.outcome = ActionState.SUCCEEDED

    def dispatch(self, tenant_id: uuid.UUID, action: StoredAction) -> StoredAction:
        self.calls.append((tenant_id, action.id))
        updated = dataclasses.replace(action, state=self.outcome)
        for slot, (owner, stored) in self.actions.rows.items():
            if stored.id == action.id:
                self.actions.rows[slot] = (owner, updated)
        return updated


@pytest.fixture
def credentials() -> FakeCredentials:
    return FakeCredentials()


@pytest.fixture
def actions() -> FakeActions:
    return FakeActions()


@pytest.fixture
def dispatcher(actions: FakeActions) -> FakeDispatcher:
    return FakeDispatcher(actions)


@pytest.fixture
def app(credentials: FakeCredentials, actions: FakeActions, dispatcher: FakeDispatcher) -> FastAPI:
    application = create_app(Settings(), executor_client=UnusedExecutor())

    def credential_store() -> CredentialStore:
        return credentials

    def action_store() -> ActionStore:
        return actions

    def fake_dispatcher() -> ActionDispatcher:
        return dispatcher

    application.dependency_overrides[get_credential_store] = credential_store
    application.dependency_overrides[get_action_store] = action_store
    application.dependency_overrides[get_dispatcher] = fake_dispatcher
    return application


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture
def agent_key(credentials: FakeCredentials) -> ApiKey:
    return credentials.add(AGENT)


def _headers(key: ApiKey, idempotency_key: str | None = "key-1", **extra: str) -> dict[str, str]:
    headers = {"Authorization": f"Bearer {key.value}", "Content-Type": "application/json"}
    if idempotency_key is not None:
        headers["Idempotency-Key"] = idempotency_key
    headers.update(extra)
    return headers


def _refund(**args: Any) -> dict[str, Any]:
    arguments: dict[str, Any] = {"order_id": ORDER, "amount_minor": 1000, "currency": "EUR"}
    arguments.update(args)
    return {"tool": "refund.create", "version": 1, "arguments": arguments}


def _post(client: TestClient, key: ApiKey, body: object, **headers: Any) -> Any:
    content = body if isinstance(body, bytes) else json.dumps(body).encode()
    return client.post("/v1/actions", content=content, headers=_headers(key, **headers))


def _problem(response: Any, status: int, code: str) -> dict[str, Any]:
    assert response.status_code == status, response.content
    assert response.headers["content-type"] == "application/problem+json"
    body: dict[str, Any] = response.json()
    assert body["status"] == status
    assert body["code"] == code
    assert MARKER not in response.text
    return body


# --- success, replay, conflict ------------------------------------------------------------


def test_new_request_returns_201_with_decision(
    client: TestClient, agent_key: ApiKey, actions: FakeActions, dispatcher: FakeDispatcher
) -> None:
    correlation = str(uuid.uuid4())

    response = _post(client, agent_key, _refund(), **{"X-Correlation-Id": correlation})

    assert response.status_code == 201
    body = response.json()
    assert set(body) == {"id", "state", "decision", "correlation_id"}
    assert body["state"] == "SUCCEEDED"  # the state after dispatch, not AUTHORIZED
    assert dispatcher.calls == [(AGENT.tenant_id, uuid.UUID(body["id"]))]
    assert body["decision"] == {
        "effect": "allow",
        "reason_code": "REFUND_WITHIN_AUTO_LIMIT",
        "rule_id": "refund-allow-small",
        "policy_version_id": str(POLICY_ID),
    }
    assert body["correlation_id"] == correlation
    assert response.headers["location"] == f"/v1/actions/{body['id']}"
    principal, call, key, corr = actions.calls[0]
    assert principal == AGENT  # from the credential, never from the body
    assert (call.tool_id, call.version, key) == ("refund.create", 1, "key-1")
    assert str(corr) == correlation


def test_correlation_id_is_generated_when_absent(client: TestClient, agent_key: ApiKey) -> None:
    body = _post(client, agent_key, _refund()).json()
    assert uuid.UUID(body["correlation_id"]).version == 4


def test_response_header_is_the_stored_correlation_id(
    client: TestClient, agent_key: ApiKey
) -> None:
    first_id, second_id = uuid.uuid4(), uuid.uuid4()
    created = _post(client, agent_key, _refund(), **{"X-Correlation-Id": str(first_id)})
    assert created.headers.get_list("X-Correlation-Id") == [str(first_id)]

    # A replay under another inbound id answers with the stored request's id.
    replay = _post(client, agent_key, _refund(), **{"X-Correlation-Id": str(second_id)})
    assert replay.status_code == 200
    assert replay.json()["correlation_id"] == str(first_id)
    assert replay.headers.get_list("X-Correlation-Id") == [str(first_id)]

    read = client.get(
        f"/v1/actions/{created.json()['id']}",
        headers={"Authorization": f"Bearer {agent_key.value}", "X-Correlation-Id": str(second_id)},
    )
    assert read.headers.get_list("X-Correlation-Id") == [str(first_id)]


def test_generated_correlation_id_is_stored_and_returned(
    client: TestClient, agent_key: ApiKey, actions: FakeActions
) -> None:
    response = _post(client, agent_key, _refund())
    stored = actions.calls[0][3]
    assert response.headers["X-Correlation-Id"] == str(stored) == response.json()["correlation_id"]


def test_errors_carry_the_inbound_or_a_generated_correlation_id(
    client: TestClient, agent_key: ApiKey
) -> None:
    inbound = str(uuid.uuid4())
    missing_key = _post(
        client, agent_key, _refund(), idempotency_key=None, **{"X-Correlation-Id": inbound}
    )
    _problem(missing_key, 400, "IDEMPOTENCY_KEY_MISSING")
    assert missing_key.headers["X-Correlation-Id"] == inbound

    unauthenticated = client.get("/v1/actions/" + inbound, headers={"X-Correlation-Id": inbound})
    assert unauthenticated.status_code == 401
    assert unauthenticated.headers["X-Correlation-Id"] == inbound

    unknown = client.get(
        f"/v1/actions/{uuid.uuid4()}", headers={"Authorization": f"Bearer {agent_key.value}"}
    )
    assert unknown.status_code == 404
    assert uuid.UUID(unknown.headers["X-Correlation-Id"]).version == 4

    invalid = _post(client, agent_key, _refund(), **{"X-Correlation-Id": MARKER})
    _problem(invalid, 400, "CORRELATION_ID_INVALID")
    assert uuid.UUID(invalid.headers["X-Correlation-Id"]).version == 4


def test_replay_returns_200_with_the_same_request(
    client: TestClient, agent_key: ApiKey, actions: FakeActions
) -> None:
    first = _post(client, agent_key, _refund())
    # Same request in another JSON spelling: key order and UUID case differ.
    replay_body = (
        b'{"arguments":{"currency":"EUR","amount_minor":1000,"order_id":"'
        + ORDER.upper().encode()
        + b'"},"version":1,"tool":"refund.create"}'
    )
    replay = _post(client, agent_key, replay_body)

    assert (first.status_code, replay.status_code) == (201, 200)
    assert replay.json() == first.json()
    assert len(actions.rows) == 1


@pytest.mark.parametrize(
    "outcome",
    [
        ActionState.SUCCEEDED,
        ActionState.FAILED,
        ActionState.EXPIRED,
        ActionState.REVOKED,
        ActionState.UNKNOWN,
    ],
)
def test_response_reports_the_state_after_dispatch(
    client: TestClient, agent_key: ApiKey, dispatcher: FakeDispatcher, outcome: ActionState
) -> None:
    dispatcher.outcome = outcome

    response = _post(client, agent_key, _refund())

    assert response.status_code == 201
    assert response.json()["state"] == outcome.value


def test_replay_never_re_dispatches(
    client: TestClient, agent_key: ApiKey, dispatcher: FakeDispatcher
) -> None:
    dispatcher.outcome = ActionState.UNKNOWN
    first = _post(client, agent_key, _refund())
    replay = _post(client, agent_key, _refund())

    assert (first.status_code, replay.status_code) == (201, 200)
    assert replay.json()["state"] == "UNKNOWN"
    assert len(dispatcher.calls) == 1


@pytest.mark.parametrize(
    ("state", "effect"),
    [
        (ActionState.PENDING_APPROVAL, "require_approval"),
        (ActionState.DENIED, "deny"),
    ],
)
def test_only_authorized_requests_are_dispatched(
    client: TestClient,
    agent_key: ApiKey,
    actions: FakeActions,
    dispatcher: FakeDispatcher,
    state: ActionState,
    effect: str,
) -> None:
    actions.decision = (state, effect)

    response = _post(client, agent_key, _refund())

    assert response.status_code == 201
    assert response.json()["state"] == state.value
    assert dispatcher.calls == []


def test_same_key_different_request_is_409(
    client: TestClient, agent_key: ApiKey, actions: FakeActions
) -> None:
    assert _post(client, agent_key, _refund()).status_code == 201

    response = _post(client, agent_key, _refund(amount_minor=1001))

    _problem(response, 409, "IDEMPOTENCY_CONFLICT")
    assert len(actions.rows) == 1


def test_keys_are_scoped_to_the_agent(
    client: TestClient, credentials: FakeCredentials, agent_key: ApiKey
) -> None:
    other = credentials.add(OTHER_AGENT)
    first = _post(client, agent_key, _refund())
    second = _post(client, other, _refund(amount_minor=2000))
    assert (first.status_code, second.status_code) == (201, 201)
    assert first.json()["id"] != second.json()["id"]


def test_database_error_is_503_and_nothing_is_returned(
    client: TestClient, agent_key: ApiKey, actions: FakeActions
) -> None:
    actions.fail = OperationalError("INSERT", {}, ConnectionRefusedError("down"))

    response = _post(client, agent_key, _refund())

    body = _problem(response, 503, "DATABASE_UNAVAILABLE")
    assert "INSERT" not in response.text and "down" not in response.text
    assert set(body) == {"type", "title", "status", "detail", "code"}
    assert actions.rows == {}


# --- authentication -----------------------------------------------------------------------


def test_requires_an_agent_credential(
    client: TestClient, credentials: FakeCredentials, actions: FakeActions
) -> None:
    reviewer = credentials.add(REVIEWER)
    no_auth = client.post("/v1/actions", content=b"{}", headers={"Idempotency-Key": "k"})
    as_reviewer = _post(client, reviewer, _refund())
    assert no_auth.status_code == 401
    assert as_reviewer.status_code == 403
    assert actions.calls == []


def test_authentication_runs_before_body_validation(client: TestClient) -> None:
    response = client.post("/v1/actions", content=b"{", headers={"Idempotency-Key": "k"})
    assert response.status_code == 401


# --- headers ------------------------------------------------------------------------------


def test_missing_idempotency_key_is_400(
    client: TestClient, agent_key: ApiKey, actions: FakeActions
) -> None:
    response = _post(client, agent_key, _refund(), idempotency_key=None)
    _problem(response, 400, "IDEMPOTENCY_KEY_MISSING")
    assert actions.calls == []


@pytest.mark.parametrize(
    "value",
    ["", " ", "a b", "a/b", "a.b", "key\t", "x" * 129, "caf" + chr(0xE9), MARKER + "!"],
)
def test_invalid_idempotency_key_is_400(
    client: TestClient, agent_key: ApiKey, actions: FakeActions, value: str
) -> None:
    response = client.post(
        "/v1/actions",
        content=json.dumps(_refund()).encode(),
        headers=[
            ("Authorization", f"Bearer {agent_key.value}"),
            ("Idempotency-Key", value.encode("utf-8")),  # non-ASCII sent as raw bytes
        ],
    )
    _problem(response, 400, "IDEMPOTENCY_KEY_INVALID")
    assert actions.calls == []


@pytest.mark.parametrize("value", ["a", "A-Z_a-z_0-9", "x" * 128])
def test_valid_idempotency_keys_are_accepted(
    client: TestClient, agent_key: ApiKey, value: str
) -> None:
    assert _post(client, agent_key, _refund(), idempotency_key=value).status_code == 201


def test_repeated_idempotency_key_header_is_400(client: TestClient, agent_key: ApiKey) -> None:
    response = client.post(
        "/v1/actions",
        content=json.dumps(_refund()).encode(),
        headers=[
            ("Authorization", f"Bearer {agent_key.value}"),
            ("Idempotency-Key", "one"),
            ("Idempotency-Key", "two"),
        ],
    )
    _problem(response, 400, "IDEMPOTENCY_KEY_INVALID")


@pytest.mark.parametrize("value", ["nope", MARKER, ORDER.replace("-", ""), "{" + ORDER + "}"])
def test_invalid_correlation_id_is_400(
    client: TestClient, agent_key: ApiKey, actions: FakeActions, value: str
) -> None:
    response = _post(client, agent_key, _refund(), **{"X-Correlation-Id": value})
    _problem(response, 400, "CORRELATION_ID_INVALID")
    assert actions.calls == []


# --- body ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "status", "code"),
    [
        (b"{", 400, "INVALID_JSON"),
        (b"", 400, "INVALID_JSON"),
        (b'{"tool":"refund.create","version":1,"arguments":{"amount_minor":10.5}}', 400,
         "FLOAT_NOT_ALLOWED"),
        (b'{"tool":"a","tool":"b","version":1,"arguments":{}}', 400, "DUPLICATE_KEY"),
        (b'{"tool":"x","version":NaN,"arguments":{}}', 400, "NON_FINITE_NUMBER"),
        (b'\xef\xbb\xbf{"tool":"x","version":1,"arguments":{}}', 400, "INVALID_ENCODING"),
        (b'{"tool":"\xff","version":1,"arguments":{}}', 400, "INVALID_ENCODING"),
        (b"[" * 40 + b"]" * 40, 400, "TOO_DEEP"),
        (b'{"pad":"' + b"x" * MAX_ACTION_BODY_BYTES + b'"}', 413, "TOO_LARGE"),
    ],
)  # fmt: skip
def test_malformed_body(
    client: TestClient, agent_key: ApiKey, actions: FakeActions, raw: bytes, status: int, code: str
) -> None:
    _problem(_post(client, agent_key, raw), status, code)
    assert actions.calls == []


def test_body_at_the_limit_is_read(client: TestClient, agent_key: ApiKey) -> None:
    base = json.dumps(_refund()).encode()
    padded = base[:-1] + b" " * (MAX_ACTION_BODY_BYTES - len(base)) + b"}"
    assert len(padded) == MAX_ACTION_BODY_BYTES
    assert _post(client, agent_key, padded).status_code == 201


def test_oversized_streamed_body_without_length_is_413(
    client: TestClient, agent_key: ApiKey, actions: FakeActions
) -> None:
    def chunks() -> Iterator[bytes]:
        for _ in range(4):
            yield b" " * (MAX_ACTION_BODY_BYTES // 2)

    response = client.post("/v1/actions", content=chunks(), headers=_headers(agent_key))
    _problem(response, 413, "TOO_LARGE")
    assert actions.calls == []


@pytest.mark.parametrize(
    ("body", "errors"),
    [
        ([], [{"path": "", "code": "model_type"}]),
        ("refund", [{"path": "", "code": "model_type"}]),
        ({}, [{"path": p, "code": "missing"} for p in ("tool", "version", "arguments")]),
        (_refund() | {MARKER: 1}, [{"path": "", "code": "extra_forbidden"}]),
        (_refund() | {"tool": 7}, [{"path": "tool", "code": "string_type"}]),
        (_refund() | {"version": "1"}, [{"path": "version", "code": "int_type"}]),
        (_refund() | {"version": True}, [{"path": "version", "code": "int_type"}]),
        (_refund() | {"arguments": [MARKER]}, [{"path": "arguments", "code": "dict_type"}]),
    ],
)
def test_wrong_body_shape_is_422(
    client: TestClient, agent_key: ApiKey, actions: FakeActions, body: object, errors: list[Any]
) -> None:
    problem = _problem(_post(client, agent_key, body), 422, "INVALID_REQUEST")
    assert problem["errors"] == errors
    assert actions.calls == []


@pytest.mark.parametrize(
    ("tool", "version"),
    [(MARKER, 1), ("refund.create", 2), ("orders.read", 0), ("Refund.Create", 1)],
)
def test_unknown_tool_is_422(
    client: TestClient, agent_key: ApiKey, actions: FakeActions, tool: str, version: int
) -> None:
    body = {"tool": tool, "version": version, "arguments": {"order_id": ORDER}}
    problem = _problem(_post(client, agent_key, body), 422, "UNKNOWN_TOOL")
    assert "errors" not in problem
    assert actions.calls == []


@pytest.mark.parametrize(
    ("arguments", "errors"),
    [
        ({"order_id": ORDER, "amount_minor": MARKER, "currency": "EUR"},
         [{"path": "amount_minor", "code": "int_type"}]),
        ({"order_id": MARKER, "amount_minor": 1, "currency": MARKER},
         [{"path": "order_id", "code": "uuid_format"},
          {"path": "currency", "code": "string_pattern_mismatch"}]),
        ({"order_id": ORDER, "amount_minor": 0, "currency": "EUR"},
         [{"path": "amount_minor", "code": "greater_than_equal"}]),
        ({"order_id": ORDER, "amount_minor": True, "currency": "EUR"},
         [{"path": "amount_minor", "code": "int_type"}]),
        ({"order_id": ORDER, "amount_minor": 1, "currency": "EUR", MARKER: MARKER},
         [{"path": "", "code": "extra_forbidden"}]),
        ({"order_id": ORDER}, [{"path": "amount_minor", "code": "missing"},
                               {"path": "currency", "code": "missing"}]),
    ],
)  # fmt: skip
def test_invalid_arguments_are_422_with_paths_and_codes(
    client: TestClient,
    agent_key: ApiKey,
    actions: FakeActions,
    arguments: dict[str, Any],
    errors: list[Any],
) -> None:
    body = {"tool": "refund.create", "version": 1, "arguments": arguments}
    problem = _problem(_post(client, agent_key, body), 422, "INVALID_ARGS")
    assert problem["errors"] == errors
    assert actions.calls == []


# --- GET ----------------------------------------------------------------------------------


def test_get_returns_the_same_body_as_the_submission(client: TestClient, agent_key: ApiKey) -> None:
    created = _post(client, agent_key, _refund()).json()

    response = client.get(f"/v1/actions/{created['id']}", headers=_headers(agent_key))

    assert response.status_code == 200
    assert response.json() == created


def test_get_by_upper_case_id_finds_the_request(client: TestClient, agent_key: ApiKey) -> None:
    created = _post(client, agent_key, _refund()).json()
    response = client.get(f"/v1/actions/{created['id'].upper()}", headers=_headers(agent_key))
    assert response.status_code == 200


def test_get_404_is_identical_for_every_miss(
    client: TestClient, credentials: FakeCredentials, agent_key: ApiKey
) -> None:
    created = _post(client, agent_key, _refund()).json()
    other_agent = credentials.add(OTHER_AGENT)
    foreign_agent = credentials.add(FOREIGN_AGENT)

    responses = [
        client.get(f"/v1/actions/{created['id']}", headers=_headers(other_agent)),
        client.get(f"/v1/actions/{created['id']}", headers=_headers(foreign_agent)),
        client.get(f"/v1/actions/{uuid.uuid4()}", headers=_headers(agent_key)),
        client.get(f"/v1/actions/{MARKER}", headers=_headers(agent_key)),
        client.get(f"/v1/actions/{created['id'].replace('-', '')}", headers=_headers(agent_key)),
    ]

    for response in responses:
        _problem(response, 404, "NOT_FOUND")
    assert len({r.content for r in responses}) == 1


def test_get_requires_an_agent(client: TestClient, credentials: FakeCredentials) -> None:
    reviewer = credentials.add(REVIEWER)
    assert client.get(f"/v1/actions/{uuid.uuid4()}").status_code == 401
    assert client.get(f"/v1/actions/{uuid.uuid4()}", headers=_headers(reviewer)).status_code == 403


def test_get_database_error_is_503(
    client: TestClient, agent_key: ApiKey, actions: FakeActions
) -> None:
    actions.fail = OperationalError("SELECT", {}, ConnectionRefusedError("down"))
    response = client.get(f"/v1/actions/{uuid.uuid4()}", headers=_headers(agent_key))
    _problem(response, 503, "DATABASE_UNAVAILABLE")


# --- pure helpers -------------------------------------------------------------------------


def test_parse_submission_returns_the_typed_fields() -> None:
    raw = b'{"tool":"orders.read","version":1,"arguments":{"order_id":"x"}}'
    assert parse_submission(raw) == Submission("orders.read", 1, {"order_id": "x"})


def test_parse_submission_errors_carry_no_input() -> None:
    with pytest.raises(SubmissionError) as excinfo:
        parse_submission(json.dumps({MARKER: MARKER, "tool": [MARKER]}).encode())
    assert MARKER not in str(excinfo.value)
    assert excinfo.value.errors == (
        ArgError("", "extra_forbidden"),
        ArgError("version", "missing"),
        ArgError("arguments", "missing"),
        ArgError("tool", "string_type"),
    )


def test_parse_submission_strict_json_errors_propagate() -> None:
    with pytest.raises(StrictJsonError) as excinfo:
        parse_submission(b'{"tool":"x","version":1.0,"arguments":{}}')
    assert excinfo.value.code is StrictJsonErrorCode.FLOAT_NOT_ALLOWED


def test_action_body_maps_absent_rule_and_policy_to_null() -> None:
    action = StoredAction(
        id=uuid.UUID(int=1),
        state=ActionState.DENIED,
        effect="deny",
        reason_code="NO_POLICY",
        rule_id=None,
        policy_version_id=None,
        correlation_id=uuid.UUID(int=2),
        request_hash="0" * 64,
    )
    assert action_body(action) == {
        "id": "00000000-0000-0000-0000-000000000001",
        "state": "DENIED",
        "decision": {
            "effect": "deny",
            "reason_code": "NO_POLICY",
            "rule_id": None,
            "policy_version_id": None,
        },
        "correlation_id": "00000000-0000-0000-0000-000000000002",
    }
