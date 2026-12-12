"""Shared fixtures for the agent unit tests (TASK-029): a fixed clock, the journal in a
temporary directory, the fake gateway (`tests.unit.gateway_fakes.Script` behind one
`httpx.MockTransport` for both the intent client and the read helper), the scripted model
and turn builders. No network, no file outside `tmp_path`.
"""

import datetime
import itertools
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import httpx
from agentguard_agent.fake_model import ScriptedModel
from agentguard_agent.journal import Journal
from agentguard_agent.model import ModelTurn, ToolCall, ToolResult
from agentguard_agent.orchestrator import Bounds, IntentSender, Orchestrator

from agentguard.client.intent import IntentClient
from agentguard.client.read import OrderReader
from tests.unit.gateway_fakes import API_KEY, BASE_URL, ORDER_ID, Script

JOURNAL_NAME = "agent-journal.sqlite3"
REASON = "parcel arrived damaged; reason-marker-7f3a"


class Clock:
    """A UTC clock that advances one second per call."""

    def __init__(self) -> None:
        self.now = datetime.datetime(2026, 12, 10, 12, 0, tzinfo=datetime.UTC)

    def __call__(self) -> datetime.datetime:
        self.now += datetime.timedelta(seconds=1)
        return self.now


def open_journal(tmp_path: Path) -> Journal:
    return Journal(tmp_path / JOURNAL_NAME, gateway_url=BASE_URL, clock=Clock())


def refund_args(
    order_id: str = ORDER_ID, amount: object = 1_000, currency: str = "EUR", reason: str = REASON
) -> dict[str, object]:
    return {"order_id": order_id, "amount_minor": amount, "currency": currency, "reason": reason}


_CALL_IDS = itertools.count(1)


def next_call_id() -> str:
    """A fresh opaque call id in the provider's shape (TASK-030: pairing is by id)."""
    return f"toolu_test_{next(_CALL_IDS):06d}"


def refund(*, call_id: str | None = None, **overrides: object) -> ToolCall:
    arguments = refund_args()
    arguments.update(overrides)
    return ToolCall(next_call_id() if call_id is None else call_id, "request_refund", arguments)


def read(order_id: str = ORDER_ID, *, call_id: str | None = None) -> ToolCall:
    return ToolCall(
        next_call_id() if call_id is None else call_id, "read_order", {"order_id": order_id}
    )


def call(name: str, arguments: Mapping[str, object]) -> ToolCall:
    """Any tool call (an unknown tool too) with a fresh valid call id."""
    return ToolCall(next_call_id(), name, arguments)


def tool_turn(*calls: ToolCall, text: str = "") -> ModelTurn:
    return ModelTurn(text=text, tool_calls=calls, stop="tool_use")


def final_turn(text: str = "all done") -> ModelTurn:
    return ModelTurn(text=text, tool_calls=(), stop="end_turn")


@dataclass
class World:
    orchestrator: Orchestrator
    model: ScriptedModel
    journal: Journal
    script: Script
    intents: IntentClient
    reader: OrderReader

    def close(self) -> None:
        self.journal.close()
        self.intents.close()
        self.reader.close()

    def tool_results(self) -> list[str]:
        """Every tool result the model was shown (from its last recorded transcript)."""
        seen = self.model.transcripts[-1] if self.model.transcripts else []
        return [entry.content for entry in seen if isinstance(entry, ToolResult)]


def world(
    tmp_path: Path,
    script: Script,
    turns: list[ModelTurn],
    *,
    bounds: Bounds | None = None,
    journal: Journal | None = None,
    max_attempts: int = 3,
    sender: IntentSender | None = None,
) -> World:
    """The orchestrator on the fake gateway; `sender` replaces the intent client (only
    for `submit_bytes`; reads still go through `script`)."""
    transport = httpx.MockTransport(script)
    intents = IntentClient(
        BASE_URL,
        API_KEY,
        transport=transport,
        max_attempts=max_attempts,
        backoff_seconds=0.0,
        sleep=lambda _seconds: None,
    )
    reader = OrderReader(BASE_URL, API_KEY, transport=transport)
    model = ScriptedModel(turns)
    the_journal = open_journal(tmp_path) if journal is None else journal
    orchestrator = Orchestrator(
        model,
        intents if sender is None else sender,
        reader,
        the_journal,
        Bounds() if bounds is None else bounds,
    )
    return World(orchestrator, model, the_journal, script, intents, reader)


def wire_body(request: httpx.Request) -> Mapping[str, object]:
    import json

    document: Mapping[str, object] = json.loads(request.content)
    return document
