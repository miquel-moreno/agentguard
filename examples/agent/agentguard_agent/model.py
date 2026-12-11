"""The one narrow interface between the orchestrator and a model (ADR-003 D2).

A `ModelClient` takes the transcript and the tool definitions and returns one
`ModelTurn`. A turn's `tool_calls` are raw, **untrusted** model output: the orchestrator
validates every call locally (`agentguard_agent.tools`) and never trusts the types the
annotations claim. No SDK types appear here; the real adapter
(`agentguard_agent.anthropic_model`, TASK-030) maps to and from the provider's API.

Transcript entries:
- `UserText`: what the user typed;
- `ModelTurn`: an assistant turn, as the model returned it;
- `ToolResult`: the answer to the call whose opaque `call_id` it carries (TASK-030:
  pairing is by id, never by position), always a fixed sentence from
  `agentguard_agent.messages` or the five validated order fields.

`StopReason` `other` stands for any provider stop reason this interface does not name
(`stop_sequence`, `pause_turn`, a future value); the orchestrator treats it like
`max_tokens` and `refusal`: nothing of that turn runs.

`ModelUnavailableError` is the only exception a model client raises on purpose: a fixed
message (`model unavailable`) and a `code` from the closed set `ModelUnavailableCode`.
It never carries provider text, a response body, a request id or a key.
"""

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Any, Final, Literal, Protocol

StopReason = Literal["end_turn", "tool_use", "max_tokens", "refusal", "other"]


@dataclass(frozen=True, slots=True)
class ToolCall:
    """One tool call as the model emitted it: untrusted. `call_id` is the provider's
    opaque id, `arguments` may hold anything."""

    call_id: str
    name: str
    arguments: Mapping[str, object]


@dataclass(frozen=True, slots=True)
class ModelTurn:
    text: str
    tool_calls: Sequence[ToolCall]
    stop: StopReason


@dataclass(frozen=True, slots=True)
class UserText:
    text: str


@dataclass(frozen=True, slots=True)
class ToolResult:
    call_id: str
    content: str


TranscriptEntry = UserText | ModelTurn | ToolResult


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """A tool definition shown to the model. The schema is kept as JSON text so the
    definition is immutable; `input_schema()` returns a fresh dict each time."""

    name: str
    description: str
    schema_json: str

    def input_schema(self) -> dict[str, Any]:
        schema: dict[str, Any] = json.loads(self.schema_json)
        return schema


class ModelUnavailableCode(StrEnum):
    TIMEOUT = "TIMEOUT"
    CONNECTION = "CONNECTION"
    RATE_LIMITED = "RATE_LIMITED"
    SERVER_ERROR = "SERVER_ERROR"
    BAD_REQUEST = "BAD_REQUEST"
    AUTH = "AUTH"
    OTHER = "OTHER"


MODEL_UNAVAILABLE_MESSAGE: Final = "model unavailable"


class ModelUnavailableError(Exception):
    """The model could not answer this turn. Fixed message; `code` is safe to log."""

    def __init__(self, code: ModelUnavailableCode | str) -> None:
        super().__init__(MODEL_UNAVAILABLE_MESSAGE)
        self.code = ModelUnavailableCode(code)  # ValueError outside the closed set


class ModelClient(Protocol):
    def next_turn(
        self, transcript: Sequence[TranscriptEntry], tools: Sequence[ToolSpec]
    ) -> ModelTurn: ...
