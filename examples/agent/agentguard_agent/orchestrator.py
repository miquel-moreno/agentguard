"""The orchestrator: the loop, the duplicate guard, sending and recovery (ADR-003 D4,
Amendment 1). It owns every intent; the model never does.

`Orchestrator(model, intent_client, reader, journal, bounds)`:

- `handle_user_message(text)` runs at most `max_model_turns` (8) model turns. A turn that
  ends `max_tokens`, `refusal`, `other` or with any stop reason other than `end_turn` /
  `tool_use` executes nothing and answers `the assistant could not complete this
  request` (the turn is not kept in the transcript: its tool calls are never answered).
  `end_turn` returns the model's text; tool calls in it are never executed. `tool_use`
  with more than `max_tool_calls` (1) calls answers every call `tool call rejected
  (TOO_MANY_CALLS)` and executes none. Past the turn bound: `turn limit reached`.
- Call ids (TASK-030): every result carries its call's opaque `call_id`, copied
  unchanged (pairing by id, never by position; never shown in a sentence or logged). A
  call that is not a `ToolCall` with a `str` id matching `CALL_ID`, or two calls of one
  turn sharing an id, end the turn like a bad stop reason: nothing runs, the turn is not
  kept, `the assistant could not complete this request`.
- `ModelUnavailableError` out of the model (TASK-030): a fixed log line with its code,
  the answer `the assistant is unavailable right now`; nothing runs and the failed call
  adds nothing to the transcript. Any other exception from the model propagates.
- `read_order` → the strict read helper (a new key per read); the model gets the five
  fields or `read not available: <STATE> <REASON_CODE>`.
- `request_refund` → validate (nothing written or sent if invalid); the journal-wide
  duplicate guard (any non-final intent for the same order, amount and currency:
  refused, nothing written or sent); the key generated once and the body serialized once
  (`agentguard.client.intent.serialize_body`), committed in the journal with its
  PENDING_SEND event; then `intent_client.submit_bytes(key, <the body read back from the
  journal>)` and one appended outcome event. The body is exactly
  `{"tool":"refund.create","version":1,"arguments":{order_id, amount_minor, currency}}`:
  never `reason`.
- An `Exception` out of `submit_bytes` → EXCEPTION (type name only) and `pending
  confirmation; do not retry`. `KeyboardInterrupt` / `SystemExit` propagate. A failure
  of the journal itself is never caught: it propagates and, before the commit, nothing
  is sent.
- `recover()` resends every non-final intent, oldest first, at most `max_resumes` (20)
  per run, with its **stored** key and **stored** body bytes; it never generates a key.
  It is an explicit call (the owner's command, and repeatable); if it has not run in this
  process, the first `handle_user_message` runs it first. Construction does no I/O.
  A resume whose outcome `(status, state, reason_code, cause)` equals the intent's
  current event appends nothing (TASK-031, decision 8: the journal does not grow with
  every recovery of a still-pending intent); the resume still counts in
  `RecoverySummary`. A first send always appends its outcome.
- Sticky uncertainty (TASK-035, post-release review PR-01; ADR-003 Amendment 6). Before
  a send, the orchestrator notes whether the intent is **uncertain**: it is a resume
  (recovery only resends non-final intents, so an earlier send may have committed, even
  one left PENDING_SEND by a crash) or `journal.ever_uncertain` holds. A `Rejected` or a
  `Conflict` for an uncertain intent, or a `NotConfirmed` with cause
  `PRIOR_ATTEMPT_UNCERTAIN` (the client saw the ambiguity within one call), is appended
  as NEEDS_RECONCILIATION with the answer's fixed code (`rejection_code`) as `cause`:
  not final, so the duplicate guard stays engaged, recovery keeps resending the stored
  key and bytes (within `max_resumes`), and the model is told `pending confirmation; do
  not retry`. Only a validated 2xx about the original request replaces it with the
  request's known state (`Recorded`: final, or PENDING_APPROVAL; `OperatorNeeded`), and
  only a final state resolves it; an operator acts at the gateway (reconcile, decide),
  after which a replay answers with that final state. A key is never generated for it. A
  fresh rejection (first send, no earlier ambiguity) stays final, as before.
- `close()` (TASK-031) closes the journal (its lock) and every collaborator that has a
  `close()`.

The model sees only the fixed sentences of `agentguard_agent.messages`, validated states
and reason codes, and the five order fields. Logs: fixed text plus codes, counts and
`type(exc).__name__` only (docs/LOGGING.md); never a key, a body, `reason`, model text
or order data.
"""

import logging
import re
from dataclasses import dataclass
from typing import Final, Protocol

from agentguard.client import intent
from agentguard.client.intent import (
    Conflict,
    IntentResult,
    NotConfirmed,
    OperatorNeeded,
    Recorded,
    Rejected,
    valid_code,
)
from agentguard.client.read import OrderView, ReadResult
from agentguard.domain.canonical import JsonValue
from agentguard_agent import messages
from agentguard_agent.journal import Intent, Journal, JournalStatus, is_final
from agentguard_agent.model import (
    ModelClient,
    ModelTurn,
    ModelUnavailableCode,
    ModelUnavailableError,
    ToolCall,
    ToolResult,
    TranscriptEntry,
    UserText,
)
from agentguard_agent.tools import (
    TOOL_SPECS,
    InvalidCall,
    ReadOrderCall,
    RefundCall,
    RejectCode,
    validate_call,
)

logger = logging.getLogger(__name__)

MAX_TOOL_CALLS: Final = 1
MAX_MODEL_TURNS: Final = 8
MAX_RESUMES: Final = 20
REFUND_TOOL: Final = "refund.create"
REFUND_TOOL_VERSION: Final = 1
# A model's tool-call id (untrusted, TASK-030): copied into the result, never shown.
CALL_ID: Final = re.compile(r"[A-Za-z0-9_-]{1,128}")
_IDENTIFIER_MAX: Final = 64


class IntentSender(Protocol):
    def submit_bytes(self, intent_key: str, content: bytes) -> IntentResult: ...


class OrderReading(Protocol):
    def read_order(self, order_id: str) -> ReadResult: ...


@dataclass(frozen=True, slots=True)
class Bounds:
    """The orchestrator's bounds; they can only be tightened below the constants."""

    max_tool_calls: int = MAX_TOOL_CALLS
    max_model_turns: int = MAX_MODEL_TURNS
    max_resumes: int = MAX_RESUMES

    def __post_init__(self) -> None:
        if not (
            1 <= self.max_tool_calls <= MAX_TOOL_CALLS
            and 1 <= self.max_model_turns <= MAX_MODEL_TURNS
            and 1 <= self.max_resumes <= MAX_RESUMES
        ):
            raise ValueError("bounds must be between 1 and the documented maximum")


@dataclass(frozen=True, slots=True)
class RecoverySummary:
    attempted: int  # intents resent in this run
    resolved: int  # of those, final now
    unresolved: int  # of those, still not final
    deferred: int  # non-final intents left for a later run (past the bound)


@dataclass(frozen=True, slots=True)
class _Outcome:
    status: JournalStatus
    state: str | None
    reason_code: str | None
    cause: str | None
    sentence: str


def _type_name(error: BaseException) -> str:
    name = type(error).__name__
    if name.isascii() and name.isidentifier() and len(name) <= _IDENTIFIER_MAX:
        return name
    return "OTHER"


def _needs_reconciliation(code: str | None) -> _Outcome:
    """A rejection or a conflict that cannot settle an uncertain intent (TASK-035)."""
    return _Outcome(
        JournalStatus.NEEDS_RECONCILIATION,
        None,
        None,
        valid_code(code),
        messages.PENDING_CONFIRMATION,
    )


def _outcome(result: IntentResult, *, uncertain: bool) -> _Outcome:
    """The journal event and the model's sentence for a client result (D4 table;
    TASK-035: `uncertain` turns a rejection or a conflict into NEEDS_RECONCILIATION)."""
    if isinstance(result, Recorded):
        state, code = valid_code(result.state), valid_code(result.reason_code)
        if is_final(JournalStatus.RECORDED, state):
            sentence = messages.recorded(state, code)
        elif state == "PENDING_APPROVAL":
            sentence = messages.AWAITING_REVIEW
        else:  # not reachable with the client's states; never final, so resumed
            sentence = messages.PENDING_CONFIRMATION
        return _Outcome(JournalStatus.RECORDED, state, code, None, sentence)
    if isinstance(result, OperatorNeeded):
        return _Outcome(
            JournalStatus.OPERATOR_NEEDED,
            valid_code(result.state),
            valid_code(result.reason_code),
            None,
            messages.PENDING_CONFIRMATION,
        )
    if isinstance(result, NotConfirmed):
        if result.cause == intent.PRIOR_ATTEMPT_UNCERTAIN:
            return _needs_reconciliation(result.answer_code)
        return _Outcome(
            JournalStatus.NOT_CONFIRMED,
            None,
            None,
            valid_code(result.cause),
            messages.PENDING_CONFIRMATION,
        )
    if isinstance(result, Conflict):
        if uncertain:
            return _needs_reconciliation(intent.rejection_code(409, result.code))
        return _Outcome(
            JournalStatus.CONFLICT, None, None, valid_code(result.code), messages.CONFLICT
        )
    if isinstance(result, Rejected):
        if uncertain:
            return _needs_reconciliation(intent.rejection_code(result.http_status, result.code))
        code = valid_code(result.code)
        return _Outcome(JournalStatus.REJECTED, None, None, code, messages.rejected(code))
    raise TypeError("unknown client result")  # a bug: never mistaken for an answer


class Orchestrator:
    def __init__(
        self,
        model: ModelClient,
        intent_client: IntentSender,
        reader: OrderReading,
        journal: Journal,
        bounds: Bounds | None = None,
    ) -> None:
        self._model = model
        self._intents = intent_client
        self._reader = reader
        self._journal = journal
        self._bounds = Bounds() if bounds is None else bounds
        self._transcript: list[TranscriptEntry] = []
        self._recovered = False

    def close(self) -> None:
        """Close the journal (its exclusive lock is released) and then the model, the
        intent client and the read helper, each if it has a `close()` (TASK-031: the
        entry point's clean shutdown)."""
        try:
            self._journal.close()
        finally:
            for part in (self._model, self._intents, self._reader):
                closer = getattr(part, "close", None)
                if callable(closer):
                    closer()

    # --- recovery -----------------------------------------------------------------------

    def recover(self) -> RecoverySummary:
        """Resend the oldest non-final intents (at most `max_resumes`) with their stored
        key and stored body bytes. Never generates a key. A journal error propagates
        and leaves recovery pending for the next call."""
        pending = self._journal.unresolved()
        batch = pending[: self._bounds.max_resumes]
        resolved = 0
        for stored in batch:
            self._send(stored, resuming=True)
            if not self._journal.is_unresolved(stored.intent_id):
                resolved += 1
        summary = RecoverySummary(
            attempted=len(batch),
            resolved=resolved,
            unresolved=len(batch) - resolved,
            deferred=len(pending) - len(batch),
        )
        self._recovered = True
        logger.info(
            "agent recovery attempted=%d resolved=%d unresolved=%d deferred=%d",
            summary.attempted,
            summary.resolved,
            summary.unresolved,
            summary.deferred,
        )
        return summary

    # --- the conversation ---------------------------------------------------------------

    def handle_user_message(self, text: str) -> str:
        if not isinstance(text, str):
            raise TypeError("the user message must be a str")
        if not self._recovered:
            self.recover()
        self._transcript.append(UserText(text))
        for _ in range(self._bounds.max_model_turns):
            try:
                turn = self._model.next_turn(tuple(self._transcript), TOOL_SPECS)
            except ModelUnavailableError as error:  # nothing runs, nothing is added
                logger.warning("agent model unavailable code=%s", _unavailable_code(error))
                return messages.MODEL_UNAVAILABLE
            stop = turn.stop
            if stop == "end_turn":
                if not isinstance(turn.text, str):
                    logger.warning("agent turn ended stop=end_turn text=invalid")
                    return messages.COULD_NOT_COMPLETE
                self._transcript.append(ModelTurn(turn.text, (), "end_turn"))
                return turn.text
            raw_calls: object = turn.tool_calls
            calls = (
                tuple(raw_calls)
                if stop == "tool_use" and isinstance(raw_calls, list | tuple)
                else ()
            )
            if not calls:  # max_tokens, refusal, other, or tool_use without a call
                logger.warning("agent turn not completed stop=%s", _stop_code(stop))
                return messages.COULD_NOT_COMPLETE
            call_ids = _call_ids(calls)
            if call_ids is None:  # an untrusted id we cannot pair a result with
                logger.warning("agent turn not completed: invalid call ids")
                return messages.COULD_NOT_COMPLETE
            self._transcript.append(turn)
            if len(calls) > self._bounds.max_tool_calls:
                logger.warning("agent tool call rejected code=%s", RejectCode.TOO_MANY_CALLS)
                rejected = messages.tool_rejected(RejectCode.TOO_MANY_CALLS)
                self._transcript.extend(ToolResult(call_id, rejected) for call_id in call_ids)
                continue
            self._transcript.append(ToolResult(call_ids[0], self._run(calls[0])))
        logger.warning("agent turn limit reached")
        return messages.TURN_LIMIT

    def _run(self, call: object) -> str:
        validated = validate_call(call)
        if isinstance(validated, InvalidCall):
            logger.warning("agent tool call rejected code=%s", validated.code)
            return messages.tool_rejected(validated.code)
        if isinstance(validated, ReadOrderCall):
            return self._read(validated)
        return self._refund(validated)

    def _read(self, call: ReadOrderCall) -> str:
        result = self._reader.read_order(call.order_id)
        if isinstance(result, OrderView):
            logger.info("agent read served")
            return messages.order(result)
        logger.info("agent read unavailable")
        return messages.read_unavailable(result.state, result.reason_code)

    def _refund(self, call: RefundCall) -> str:
        if self._journal.has_unresolved(call.order_id, call.amount_minor, call.currency):
            logger.warning("agent refund refused: an identical intent is pending")
            return messages.DUPLICATE_PENDING
        arguments: dict[str, JsonValue] = {
            "order_id": call.order_id,
            "amount_minor": call.amount_minor,
            "currency": call.currency,
        }
        body = intent.serialize_body(
            {"tool": REFUND_TOOL, "version": REFUND_TOOL_VERSION, "arguments": arguments}
        )
        stored = self._journal.create_intent(
            idempotency_key=intent.new_intent_key(),
            order_id=call.order_id,
            amount_minor=call.amount_minor,
            currency=call.currency,
            body=body,
            reason=call.reason,
        )
        return self._send(stored)

    def _record(
        self,
        intent_id: str,
        status: JournalStatus,
        *,
        state: str | None = None,
        reason_code: str | None = None,
        cause: str | None = None,
        resuming: bool,
    ) -> None:
        """Append the outcome event; a resume whose `(status, state, reason_code, cause)`
        equals the intent's current event appends nothing (TASK-031, decision 8)."""
        if resuming:
            current = self._journal.current(intent_id)
            if (current.status, current.state, current.reason_code, current.cause) == (
                status,
                state,
                reason_code,
                cause,
            ):
                return
        self._journal.append(intent_id, status, state=state, reason_code=reason_code, cause=cause)

    def _send(self, stored: Intent, *, resuming: bool = False) -> str:
        """Submit the stored key and the stored body bytes; append the outcome (a resume
        with an unchanged outcome appends nothing). A resume, or an intent whose events
        were ever uncertain, never becomes final through a rejection (TASK-035)."""
        uncertain = resuming or self._journal.ever_uncertain(stored.intent_id)
        try:
            result = self._intents.submit_bytes(stored.idempotency_key, stored.body)
        except Exception as error:  # recorded as EXCEPTION and resumed later (D4)
            name = _type_name(error)
            self._record(stored.intent_id, JournalStatus.EXCEPTION, cause=name, resuming=resuming)
            logger.warning("agent intent submit raised exc_type=%s", name)
            return messages.PENDING_CONFIRMATION
        outcome = _outcome(result, uncertain=uncertain)
        if outcome.status is JournalStatus.NEEDS_RECONCILIATION:
            logger.warning("agent intent needs reconciliation code=%s", outcome.cause or "-")
        self._record(
            stored.intent_id,
            outcome.status,
            state=outcome.state,
            reason_code=outcome.reason_code,
            cause=outcome.cause,
            resuming=resuming,
        )
        logger.info(
            "agent intent outcome status=%s state=%s",
            outcome.status,
            outcome.state or messages.NONE,
        )
        return outcome.sentence


_STOP_CODES: Final = frozenset({"end_turn", "tool_use", "max_tokens", "refusal", "other"})


def _stop_code(stop: object) -> str:
    return stop if isinstance(stop, str) and stop in _STOP_CODES else "OTHER"


def _call_ids(calls: tuple[object, ...]) -> tuple[str, ...] | None:
    """Every call's id, or None if one is not a `ToolCall` with a `str` id matching
    `CALL_ID`, or two calls share an id. The ids are copied, never shown or logged."""
    ids: list[str] = []
    for call in calls:
        call_id = call.call_id if isinstance(call, ToolCall) else None
        if not isinstance(call_id, str) or not CALL_ID.fullmatch(call_id):
            return None
        ids.append(call_id)
    return tuple(ids) if len(set(ids)) == len(ids) else None


def _unavailable_code(error: ModelUnavailableError) -> str:
    code: object = error.code
    return code.value if isinstance(code, ModelUnavailableCode) else "OTHER"
