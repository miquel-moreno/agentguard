"""TASK-029 §3.2: the optional, strictly validated `reason_code` on client results.

`Recorded` and `OperatorNeeded` carry `reason_code`, read from the answer's
`decision.reason_code` (`agentguard.api.actions.action_body`) **after** the answer was
classified exactly as before. It is set only when it is a `str` matching
`^[A-Z][A-Z0-9_]{0,63}$`; anything else gives `None`. It never turns an answer that
fails the F01 checks (TASK-027) into `Recorded`: those stay `NotConfirmed`.
`Rejected` keeps its own `code`; `NotConfirmed` and `Conflict` have no `reason_code`.
"""

import json

import httpx
import pytest

from agentguard.client import intent
from agentguard.client.intent import (
    MAX_RESPONSE_BYTES,
    Conflict,
    NotConfirmed,
    OperatorNeeded,
    Recorded,
    Rejected,
)
from tests.unit.gateway_fakes import (
    REQUEST_ID,
    Script,
    action,
    intent_client,
    json_answer,
    problem,
    refused,
)

KEY = "intent-reason-code"
BODY = b'{"tool":"refund.create","version":1,"arguments":{}}'
VALID = "REFUND_WITHIN_AUTO_LIMIT"
RID = REQUEST_ID.encode()
DECISION = b'"decision": {"effect": "allow", "reason_code": "' + VALID.encode() + b'"}'


@pytest.fixture(autouse=True)
def _no_key_generation(monkeypatch: pytest.MonkeyPatch) -> None:
    def forbidden() -> str:
        raise AssertionError("the client generated a new idempotency key")

    monkeypatch.setattr(intent, "new_intent_key", forbidden)


def _raw(status: int, content: bytes) -> httpx.Response:
    return httpx.Response(status, headers={"content-type": "application/json"}, content=content)


# --- F01 answers with a valid reason code stay unconfirmed ---------------------------------

_F01_WITH_VALID_CODE = {
    "top-level-duplicate-id": b'{"id": "'
    + RID
    + b'", "id": "'
    + RID
    + b'", "state": "SUCCEEDED", '
    + DECISION
    + b"}",
    "nested-duplicate-key": b'{"id": "' + RID + b'", "state": "SUCCEEDED", "decision": '
    b'{"reason_code": "' + VALID.encode() + b'", "reason_code": "' + VALID.encode() + b'"}}',
    "nan": b'{"id": "' + RID + b'", "state": "SUCCEEDED", "x": NaN, ' + DECISION + b"}",
    "infinity": b'{"id": "' + RID + b'", "state": "SUCCEEDED", "x": Infinity, ' + DECISION + b"}",
    "negative-infinity": b'{"id": "'
    + RID
    + b'", "state": "SUCCEEDED", "x": [-Infinity], '
    + DECISION
    + b"}",
    "fraction": b'{"id": "' + RID + b'", "state": "SUCCEEDED", "x": 1.5, ' + DECISION + b"}",
    "exponent": b'{"id": "' + RID + b'", "state": "SUCCEEDED", "x": 1e3, ' + DECISION + b"}",
    "oversize": b'{"id": "'
    + RID
    + b'", "state": "SUCCEEDED", '
    + DECISION
    + b', "pad": "'
    + b"p" * MAX_RESPONSE_BYTES
    + b'"}',
    "byte-order-mark": b"\xef\xbb\xbf"
    + b'{"id": "'
    + RID
    + b'", "state": "SUCCEEDED", '
    + DECISION
    + b"}",
    "not-utf8": b'{"id": "' + RID + b'", "state": "SUCCEEDED\xff", ' + DECISION + b"}",
    "too-deep": b'{"id": "'
    + RID
    + b'", "state": "SUCCEEDED", '
    + DECISION
    + b', "d": '
    + b"[" * 40
    + b"]" * 40
    + b"}",
    "missing-state": b'{"id": "' + RID + b'", ' + DECISION + b"}",
    "missing-id": b'{"state": "SUCCEEDED", ' + DECISION + b"}",
    "id-not-uuid": b'{"id": "not-a-uuid", "state": "SUCCEEDED", ' + DECISION + b"}",
    "id-not-string": b'{"id": 7, "state": "SUCCEEDED", ' + DECISION + b"}",
    "state-lowercase": b'{"id": "' + RID + b'", "state": "succeeded", ' + DECISION + b"}",
    "state-received": b'{"id": "' + RID + b'", "state": "RECEIVED", ' + DECISION + b"}",
    "state-unknown-name": b'{"id": "' + RID + b'", "state": "DONE", ' + DECISION + b"}",
    "array": b'[{"id": "' + RID + b'", "state": "SUCCEEDED", ' + DECISION + b"}]",
    "string": b'"SUCCEEDED"',
    "not-json": b"SUCCEEDED " + VALID.encode(),
}


@pytest.mark.parametrize(
    "content", list(_F01_WITH_VALID_CODE.values()), ids=list(_F01_WITH_VALID_CODE)
)
@pytest.mark.parametrize("status", [200, 201])
def test_an_f01_answer_with_a_valid_reason_code_is_still_not_confirmed(
    content: bytes, status: int
) -> None:
    script = Script(_raw(status, content))
    result = intent_client(script).submit_bytes(KEY, BODY)
    assert result == NotConfirmed(attempts=3, cause="INVALID_RESPONSE")
    assert not hasattr(result, "reason_code")
    assert script.keys == [KEY] * 3


def test_an_undecodable_answer_with_a_valid_reason_code_is_still_not_confirmed() -> None:
    def gateway(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            201,
            headers={"Content-Encoding": "deflate"},
            stream=httpx.ByteStream(b"\x00" + json.dumps(action("SUCCEEDED", VALID)).encode()),
        )

    script = Script(gateway)
    result = intent_client(script).submit_bytes(KEY, BODY)
    assert result == NotConfirmed(attempts=3, cause="INVALID_RESPONSE")


# --- valid answers with an invalid reason code: classified as before, code None ------------

_INVALID_CODES: dict[str, object] = {
    "null": None,
    "integer": 7,
    "boolean": True,
    "list": [VALID],
    "object": {"code": VALID},
    "empty": "",
    "lowercase": "refund_within_auto_limit",
    "leading-digit": "1REFUND",
    "leading-underscore": "_REFUND",
    "hyphen": "REFUND-OK",
    "space": "REFUND OK",
    "trailing-newline": VALID + "\n",
    "too-long": "A" * 65,
    "non-ascii": "RÉFUND",
    "non-ascii-digit": "REFUND" + chr(0x0663),  # ARABIC-INDIC DIGIT THREE
    "fullwidth": chr(0xFF32) + "EFUND",  # FULLWIDTH LATIN CAPITAL LETTER R
}


_SHAPES = (
    "decision-null",
    "decision-list",
    "decision-string",
    "reason-code-missing",
    "decision-missing",
    "reason-code-at-top-level-only",
)
INVALID_CASES = [f"code:{name}" for name in _INVALID_CODES] + [f"shape:{s}" for s in _SHAPES]


def _invalid_document(case: str, state: str) -> dict[str, object]:
    """A valid answer in `state` whose reason code is invalid or absent as `case` says."""
    kind, name = case.split(":", 1)
    if kind == "code":
        return action(state, _INVALID_CODES[name])
    document = action(state)
    if name == "reason-code-missing":
        del document["decision"]["reason_code"]
    elif name in ("decision-missing", "reason-code-at-top-level-only"):
        del document["decision"]
        if name == "reason-code-at-top-level-only":
            document["reason_code"] = VALID
    else:
        document["decision"] = {"decision-null": None, "decision-list": [VALID]}.get(name, VALID)
    return document


@pytest.mark.parametrize("case", INVALID_CASES)
@pytest.mark.parametrize("state", ["SUCCEEDED", "PENDING_APPROVAL", "DENIED", "EXPIRED"])
def test_a_valid_recorded_answer_with_an_invalid_code_is_recorded_without_it(
    case: str, state: str
) -> None:
    script = Script(json_answer(201, _invalid_document(case, state)))
    result = intent_client(script).submit_bytes(KEY, BODY)
    assert isinstance(result, Recorded)
    assert result.state == state and result.attempts == 1
    assert result.reason_code is None
    assert len(script.requests) == 1


@pytest.mark.parametrize("case", INVALID_CASES)
@pytest.mark.parametrize("state", ["UNKNOWN", "EXECUTING", "AUTHORIZED"])
def test_a_valid_operator_answer_with_an_invalid_code_needs_an_operator_without_it(
    case: str, state: str
) -> None:
    script = Script(json_answer(200, _invalid_document(case, state)))
    result = intent_client(script).submit_bytes(KEY, BODY)
    assert isinstance(result, OperatorNeeded)
    assert result.state == state
    assert result.reason_code is None


# --- valid answers with a valid code carry it -----------------------------------------------


@pytest.mark.parametrize("code", [VALID, "A", "A" * 64, "X1_2", "POLICY_STRICTER_AT_EXECUTION"])
@pytest.mark.parametrize("state", ["SUCCEEDED", "PENDING_APPROVAL", "FAILED", "REVOKED"])
def test_a_valid_recorded_answer_carries_its_code(code: str, state: str) -> None:
    result = intent_client(Script(json_answer(201, action(state, code)))).submit_bytes(KEY, BODY)
    assert isinstance(result, Recorded)
    assert result.reason_code == code


@pytest.mark.parametrize("state", ["UNKNOWN", "EXECUTING", "AUTHORIZED"])
def test_a_valid_operator_answer_carries_its_code(state: str) -> None:
    result = intent_client(Script(json_answer(200, action(state, VALID)))).submit_bytes(KEY, BODY)
    assert isinstance(result, OperatorNeeded)
    assert result.reason_code == VALID


def test_the_code_comes_from_the_final_answer_after_a_retry() -> None:
    script = Script(refused, json_answer(200, action("DENIED", "REFUND_ABOVE_APPROVAL_LIMIT")))
    result = intent_client(script).submit_bytes(KEY, BODY)
    assert isinstance(result, Recorded)
    assert result.reason_code == "REFUND_ABOVE_APPROVAL_LIMIT"


def test_the_code_never_influences_classification() -> None:
    # A code that names another state changes nothing: the state is the answer's.
    result = intent_client(Script(json_answer(201, action("PENDING_APPROVAL", "SUCCEEDED"))))
    outcome = result.submit_bytes(KEY, BODY)
    assert isinstance(outcome, Recorded) and outcome.state == "PENDING_APPROVAL"


# --- the other result kinds -----------------------------------------------------------------


def test_rejected_keeps_its_own_code_and_has_no_reason_code() -> None:
    result = intent_client(Script(problem(422, "INVALID_ARGS"))).submit_bytes(KEY, BODY)
    assert result == Rejected(http_status=422, code="INVALID_ARGS")
    assert not hasattr(result, "reason_code")


def test_conflict_and_not_confirmed_have_no_reason_code() -> None:
    conflict = intent_client(Script(problem(409, "IDEMPOTENCY_CONFLICT"))).submit_bytes(KEY, BODY)
    unconfirmed = intent_client(Script(refused)).submit_bytes(KEY, BODY)
    assert isinstance(conflict, Conflict) and isinstance(unconfirmed, NotConfirmed)
    assert not hasattr(conflict, "reason_code")
    assert not hasattr(unconfirmed, "reason_code")


def test_equality_ignores_the_reason_code() -> None:
    # Decided with the Tech Lead (TASK-029): `compare=False`, so the existing TASK-017/022/027
    # equality assertions are unchanged; the code is asserted explicitly where it matters.
    import uuid

    a = Recorded(uuid.UUID(REQUEST_ID), "SUCCEEDED", 201, 1, reason_code="A")
    b = Recorded(uuid.UUID(REQUEST_ID), "SUCCEEDED", 201, 1)
    assert a == b and b.reason_code is None
    assert OperatorNeeded(uuid.UUID(REQUEST_ID), "UNKNOWN").reason_code is None
