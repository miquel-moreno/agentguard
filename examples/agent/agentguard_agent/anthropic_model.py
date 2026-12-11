"""The real model adapter: `ModelClient` over the official `anthropic` SDK and the
Messages API (ADR-003 D2, Amendment 2). The only module that imports the SDK or its HTTP
library (`httpx2`); the AST guard (tests/unit/agent/test_agent_ast_guard.py) enforces it.

`AnthropicModel(api_key, model, *, proxy_url, http_client=None)`:

- The key comes in through the constructor only, as a `SecretStr`; this module never
  reads the environment. The SDK client gets it explicitly (so the SDK reads no
  credential from the environment), an explicit `base_url` (so `ANTHROPIC_BASE_URL` is
  ignored), `max_retries=2` and `open_telemetry=False`.
- Without `http_client`, `build_http_client(proxy_url)` builds one explicitly:
  `trust_env=False` (never an environment proxy), `follow_redirects=False`, the egress
  proxy if any, connect timeout 10 s and read/write/pool timeouts 60 s.
- One request per `next_turn`: `model`, `max_tokens` 1024, the fixed `SYSTEM_PROMPT`,
  the two tools (`tool_definitions`), `tool_choice` auto with parallel tool use disabled,
  and thinking disabled (Tech Lead decision, TASK-030: no thinking block to replay, so
  the orchestrator's transcript is the whole conversation).
- Tools are sent with `strict: true`. Strict mode rejects some JSON Schema keywords
  (`STRICT_REJECTED_KEYWORDS`, from the Messages API documentation on JSON Schema
  limitations); `strict_schema` drops them from what is **sent** only. The orchestrator's
  local validation (`agentguard_agent.tools`) is unchanged and authoritative.
- The transcript mapping (`to_api_messages`) and the response mapping
  (`from_api_message`) are pure functions. Text blocks are joined; `tool_use` blocks
  become `ToolCall(id, name, input)`; any other block is ignored. Stop reasons
  `end_turn`, `tool_use`, `max_tokens` and `refusal` map to themselves, anything else to
  `other`.
- Any SDK or `httpx2` exception, or a response of the wrong shape, raises
  `ModelUnavailableError(code)`: fixed message, a code from the closed set, never the
  exception text, a response body, a request id or the key (raised outside the `except`
  block, so no exception is chained). Any other exception propagates.
- It logs nothing and configures no logger; the entry point quiets the SDK's loggers
  (`agentguard_agent.config.quiet_sdk_loggers`).
"""

import json
from collections.abc import Mapping, Sequence
from typing import Any, Final

import anthropic
import httpx2
from anthropic.types import (
    ContentBlockParam,
    MessageParam,
    ToolChoiceAutoParam,
    ToolParam,
)
from pydantic import SecretStr

from agentguard_agent.model import (
    ModelTurn,
    ModelUnavailableCode,
    ModelUnavailableError,
    StopReason,
    ToolCall,
    ToolResult,
    ToolSpec,
    TranscriptEntry,
    UserText,
)
from agentguard_agent.prompts import SYSTEM_PROMPT

HttpClient = httpx2.Client  # the type of an injected client (config.py, tests)

API_BASE_URL: Final = "https://api.anthropic.com"
MAX_TOKENS: Final = 1024
MAX_RETRIES: Final = 2
CONNECT_TIMEOUT_SECONDS: Final = 10.0
TIMEOUT_SECONDS: Final = 60.0
# Keywords strict tool use does not accept (Messages API docs, "JSON Schema limitations":
# numerical and string-length constraints). Dropped from what is sent, never locally.
STRICT_REJECTED_KEYWORDS: Final = frozenset(
    {
        "minimum",
        "maximum",
        "exclusiveMinimum",
        "exclusiveMaximum",
        "multipleOf",
        "minLength",
        "maxLength",
    }
)
TOOL_CHOICE: Final[ToolChoiceAutoParam] = {"type": "auto", "disable_parallel_tool_use": True}


def build_http_client(
    proxy_url: str | None, *, transport: httpx2.BaseTransport | None = None
) -> httpx2.Client:
    """The SDK's HTTP client, built explicitly: never an environment proxy, never a
    redirect, the egress proxy if given. `transport` is for offline tests only."""
    return httpx2.Client(
        trust_env=False,
        follow_redirects=False,
        proxy=proxy_url,
        timeout=httpx2.Timeout(TIMEOUT_SECONDS, connect=CONNECT_TIMEOUT_SECONDS),
        transport=transport,
    )


# --- the request ----------------------------------------------------------------------------


def strict_schema(schema: Mapping[str, Any]) -> dict[str, Any]:
    """`schema` without the keywords strict mode rejects, at every level (property
    names are kept whatever they are called)."""
    sent: dict[str, Any] = {}
    for key, value in schema.items():
        if key in STRICT_REJECTED_KEYWORDS:
            continue
        if key == "properties" and isinstance(value, Mapping):
            sent[key] = {
                name: strict_schema(sub) if isinstance(sub, Mapping) else sub
                for name, sub in value.items()
            }
        elif key == "items" and isinstance(value, Mapping):
            sent[key] = strict_schema(value)
        else:
            sent[key] = value
    return sent


def tool_definitions(specs: Sequence[ToolSpec]) -> list[ToolParam]:
    """The tool definitions sent: name, description, the strict input schema, strict."""
    return [
        {
            "name": spec.name,
            "description": spec.description,
            "input_schema": strict_schema(spec.input_schema()),
            "strict": True,
        }
        for spec in specs
    ]


def _assistant_content(turn: ModelTurn) -> list[ContentBlockParam]:
    content: list[ContentBlockParam] = []
    if turn.text:
        content.append({"type": "text", "text": turn.text})
    for call in turn.tool_calls:
        arguments = call.arguments
        content.append(
            {
                "type": "tool_use",
                "id": call.call_id,
                "name": call.name,
                "input": dict(arguments) if isinstance(arguments, Mapping) else {},
            }
        )
    return content


def to_api_messages(transcript: Sequence[TranscriptEntry]) -> list[MessageParam]:
    """The transcript as Messages API messages. A `UserText` is a text block and a
    `ToolResult` a `tool_result` block (`tool_use_id` = its `call_id`), each added to
    the current user message (a new one after an assistant message). A `ModelTurn` is
    an assistant message: its text block if non-empty, then one `tool_use` block per
    call; a turn with neither is left out."""
    mapped: list[MessageParam] = []
    user: list[ContentBlockParam] | None = None
    for entry in transcript:
        if isinstance(entry, ModelTurn):
            content = _assistant_content(entry)
            if content:
                user = None
                mapped.append({"role": "assistant", "content": content})
            continue
        if user is None:
            user = []
            mapped.append({"role": "user", "content": user})
        if isinstance(entry, UserText):
            user.append({"type": "text", "text": entry.text})
        elif isinstance(entry, ToolResult):
            user.append(
                {"type": "tool_result", "tool_use_id": entry.call_id, "content": entry.content}
            )
    return mapped


# --- the response ---------------------------------------------------------------------------


def _stop(value: str) -> StopReason:
    if value == "end_turn":
        return "end_turn"
    if value == "tool_use":
        return "tool_use"
    if value == "max_tokens":
        return "max_tokens"
    if value == "refusal":
        return "refusal"
    return "other"


class _ShapeError(Exception):
    """A response the SDK accepted but that has the wrong shape for us."""


def from_api_message(message: object) -> ModelTurn:
    """The model turn of a Messages API response. Raises `ModelUnavailableError(OTHER)`
    for a response of the wrong shape."""
    try:
        return _turn(message)
    except _ShapeError:
        pass
    raise ModelUnavailableError(ModelUnavailableCode.OTHER)


def _turn(message: object) -> ModelTurn:
    content = getattr(message, "content", None)
    stop = getattr(message, "stop_reason", None)
    if not isinstance(content, list) or not isinstance(stop, str):
        raise _ShapeError
    texts: list[str] = []
    calls: list[ToolCall] = []
    for block in content:
        kind = getattr(block, "type", None)
        if kind == "text":
            text = getattr(block, "text", None)
            if not isinstance(text, str):
                raise _ShapeError
            texts.append(text)
        elif kind == "tool_use":
            call_id = getattr(block, "id", None)
            name = getattr(block, "name", None)
            arguments = getattr(block, "input", None)
            if not (
                isinstance(call_id, str) and isinstance(name, str) and isinstance(arguments, dict)
            ):
                raise _ShapeError
            calls.append(ToolCall(call_id, name, arguments))
        # Any other block (thinking, server tools, a future type) is ignored.
    return ModelTurn("\n".join(texts), tuple(calls), _stop(stop))


# --- errors ---------------------------------------------------------------------------------


def error_code(error: Exception) -> ModelUnavailableCode | None:
    """The code of an SDK or `httpx2` exception, or None for anything else."""
    if isinstance(error, anthropic.APITimeoutError | httpx2.TimeoutException):
        return ModelUnavailableCode.TIMEOUT
    if isinstance(error, anthropic.APIConnectionError | httpx2.TransportError):
        return ModelUnavailableCode.CONNECTION
    if isinstance(error, anthropic.APIStatusError):
        status = error.status_code
        if status == 429:
            return ModelUnavailableCode.RATE_LIMITED
        if status in (401, 403):
            return ModelUnavailableCode.AUTH
        if status >= 500:
            return ModelUnavailableCode.SERVER_ERROR
        if 400 <= status < 500:
            return ModelUnavailableCode.BAD_REQUEST
        return ModelUnavailableCode.OTHER
    if isinstance(error, anthropic.AnthropicError | httpx2.HTTPError):
        return ModelUnavailableCode.OTHER
    if isinstance(error, json.JSONDecodeError):  # a 200 whose body the SDK cannot parse
        return ModelUnavailableCode.OTHER
    return None


# --- the adapter ----------------------------------------------------------------------------


class AnthropicModel:
    def __init__(
        self,
        api_key: SecretStr,
        model: str,
        *,
        proxy_url: str | None,
        http_client: httpx2.Client | None = None,
    ) -> None:
        self._model = model
        self._http_client = build_http_client(proxy_url) if http_client is None else http_client
        self._client = anthropic.Anthropic(
            api_key=api_key.get_secret_value(),
            base_url=API_BASE_URL,
            max_retries=MAX_RETRIES,
            timeout=httpx2.Timeout(TIMEOUT_SECONDS, connect=CONNECT_TIMEOUT_SECONDS),
            http_client=self._http_client,
            open_telemetry=False,
        )

    def close(self) -> None:
        self._client.close()

    def next_turn(
        self, transcript: Sequence[TranscriptEntry], tools: Sequence[ToolSpec]
    ) -> ModelTurn:
        api_messages = to_api_messages(transcript)  # built outside the try: our own
        api_tools = tool_definitions(tools)  # mapping is never taken for an SDK error
        code: ModelUnavailableCode | None = None
        message: object = None
        try:
            message = self._client.messages.create(
                model=self._model,
                max_tokens=MAX_TOKENS,
                system=SYSTEM_PROMPT,
                messages=api_messages,
                tools=api_tools,
                tool_choice=TOOL_CHOICE,
                thinking={"type": "disabled"},
            )
        except Exception as error:
            code = error_code(error)
            if code is None:
                raise
        if code is not None:  # raised here, outside the except block: nothing chained
            raise ModelUnavailableError(code)
        return from_api_message(message)
