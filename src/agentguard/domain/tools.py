"""Registered tools and strict validation of their arguments (T1, T4).

Each (tool_id, version) maps to a Pydantic model with `extra="forbid"` and `strict=True`:
no coercion (`True` is not an int, `"100"` is not an int), no unknown fields. The models
mirror the JSON Schemas stored in `tool_definitions` (see `agentguard.seed`); a unit test
checks both accept exactly the same cases.

Validation errors expose field paths and error codes only, never the submitted values.
"""

import re
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from typing import Annotated

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, ValidationError
from pydantic_core import PydanticCustomError

from agentguard.domain.canonical import JsonValue

MAX_REFUND_MINOR = 10_000_000  # 100,000.00 in a two-decimal currency; a demo ceiling.

# RFC 9562 textual form (hyphenated, either case). Mirrors `"format": "uuid"`; braces,
# `urn:uuid:` prefixes and unhyphenated forms that uuid.UUID() would accept are refused.
_HEX = "[0-9a-fA-F]"
_UUID_TEXT = re.compile(f"{_HEX}{{8}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{4}}-{_HEX}{{12}}")


def _uuid_from_text(value: object) -> object:
    if isinstance(value, uuid.UUID):
        return value
    if isinstance(value, str) and _UUID_TEXT.fullmatch(value):
        return uuid.UUID(value)
    raise PydanticCustomError("uuid_format", "must be a hyphenated UUID string")


StrictUuid = Annotated[uuid.UUID, BeforeValidator(_uuid_from_text)]
Currency = Annotated[str, Field(pattern=r"^[A-Z]{3}$")]
AmountMinor = Annotated[int, Field(ge=1, le=MAX_REFUND_MINOR)]


class ToolArgs(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class OrderToolArgs(ToolArgs):
    """Arguments of tools that act on one order (the resource the facts are about)."""

    order_id: StrictUuid


class OrdersReadArgsV1(OrderToolArgs):
    pass


class RefundCreateArgsV1(OrderToolArgs):
    amount_minor: AmountMinor
    currency: Currency


@dataclass(frozen=True, slots=True)
class ToolSpec:
    """A registered tool version.

    `read_only`: the tool can have no effect. Its `allow` requests are served by the
    gateway in transaction R (`agentguard.persistence.reads`): no execution grant, no
    executor call (TASK-013). It mirrors `tool_definitions.read_only` (migration 0010
    and the seed); a unit test keeps them in sync.
    """

    model: type[ToolArgs]
    read_only: bool


TOOL_SPECS: Mapping[tuple[str, int], ToolSpec] = MappingProxyType(
    {
        ("orders.read", 1): ToolSpec(OrdersReadArgsV1, read_only=True),
        ("refund.create", 1): ToolSpec(RefundCreateArgsV1, read_only=False),
    }
)

TOOLS: Mapping[tuple[str, int], type[ToolArgs]] = MappingProxyType(
    {key: spec.model for key, spec in TOOL_SPECS.items()}
)


# The tool whose amount thresholds are cumulative per order (TASK-017, audit finding M01,
# PO decision C4 = B): its `amount_gt` / `amount_lte` conditions compare the order's
# refunded amount + the in-flight requests' amounts + this call's amount (ADR-001).
CUMULATIVE_AMOUNT_TOOL = "refund.create"


def is_read_only(tool_id: str, version: int) -> bool:
    """True only for a registered read-only tool version (unknown -> False, fail closed:
    an unknown tool is never served without the executor's checks)."""
    spec = TOOL_SPECS.get((tool_id, version)) if type(version) is int else None
    return spec is not None and spec.read_only


class UnknownToolError(LookupError):
    """The (tool_id, version) pair is not registered. Default deny (T1)."""

    def __init__(self) -> None:
        super().__init__("UNKNOWN_TOOL")


@dataclass(frozen=True, slots=True)
class ArgError:
    path: str  # dotted location, e.g. "amount_minor"; "" for the arguments object itself
    code: str  # Pydantic error type, e.g. "int_type", "extra_forbidden", "uuid_format"


class ToolArgsError(ValueError):
    """Arguments failed validation. Carries paths and codes only, never input values."""

    def __init__(self, errors: tuple[ArgError, ...]) -> None:
        super().__init__("INVALID_ARGS: " + ", ".join(f"{e.path or '$'}:{e.code}" for e in errors))
        self.errors = errors


@dataclass(frozen=True, slots=True)
class ToolCall:
    """A tool call whose arguments were validated against the registered model."""

    tool_id: str
    version: int
    args: ToolArgs

    def __post_init__(self) -> None:
        if type(self.args) is not TOOLS.get((self.tool_id, self.version)):
            raise UnknownToolError()


def get_tool_model(tool_id: str, version: int) -> type[ToolArgs]:
    # `type(version) is int` keeps `True` from looking up version 1.
    model = TOOLS.get((tool_id, version)) if type(version) is int else None
    if model is None:
        raise UnknownToolError()
    return model


def validate_tool_call(tool_id: str, version: int, args: JsonValue) -> ToolCall:
    """Validate `args` for the registered tool or raise UnknownToolError / ToolArgsError."""
    model = get_tool_model(tool_id, version)
    try:
        validated = model.model_validate(args)
    except ValidationError as exc:
        raise ToolArgsError(_public_errors(exc)) from None
    return ToolCall(tool_id, version, validated)


def _public_errors(exc: ValidationError) -> tuple[ArgError, ...]:
    """Locations and codes only. The name of an unknown key is submitted input too, so an
    `extra_forbidden` error is reported at the enclosing object, once per object."""
    errors: list[ArgError] = []
    for error in exc.errors(include_url=False, include_context=False, include_input=False):
        loc = error["loc"]
        if error["type"] == "extra_forbidden":
            loc = loc[:-1]
        entry = ArgError(".".join(str(part) for part in loc), error["type"])
        if entry not in errors:
            errors.append(entry)
    return tuple(errors)
