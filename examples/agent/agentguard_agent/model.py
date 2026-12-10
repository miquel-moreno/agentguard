"""The one narrow interface between the orchestrator and a model (ADR-003 D2).

A `ModelClient` takes the transcript and the tool definitions and returns one
`ModelTurn`. A turn's `tool_calls` are raw, **untrusted** model output: the orchestrator
validates every call locally (`agentguard_agent.tools`) and never trusts the types the
annotations claim. No SDK types appear here; the real adapter (TASK-030) maps to and from
the provider's API.

Transcript entries:
- `UserText`: what the user typed;
- `ModelTurn`: an assistant turn, as the model returned it;
- `ToolResult`: the answer to the turn's call number `call_index`, always a fixed
  sentence from `agentguard_agent.messages` or the five validated order fields.
"""

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Literal, Protocol

StopReason = Literal["end_turn", "tool_use", "max_tokens", "refusal"]


@dataclass(frozen=True, slots=True)
class ToolCall:
    """One tool call as the model emitted it: untrusted, `arguments` may hold anything."""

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
    call_index: int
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


class ModelClient(Protocol):
    def next_turn(
        self, transcript: Sequence[TranscriptEntry], tools: Sequence[ToolSpec]
    ) -> ModelTurn: ...
