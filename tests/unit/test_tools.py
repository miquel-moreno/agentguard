import re
import uuid
from typing import Any, cast

import pytest
from pydantic import ValidationError

from agentguard.domain.canonical import JsonValue
from agentguard.domain.tools import (
    MAX_REFUND_MINOR,
    TOOLS,
    ArgError,
    OrdersReadArgsV1,
    RefundCreateArgsV1,
    ToolArgsError,
    ToolCall,
    UnknownToolError,
    get_tool_model,
    validate_tool_call,
)
from agentguard.seed import ORDERS_READ_SCHEMA, REFUND_CREATE_SCHEMA
from agentguard.seed import TOOLS as SEEDED_TOOLS

ORDER = "6f1c2a7e-3b4d-4e8f-9a1b-2c3d4e5f6a7b"


def _refund(**overrides: JsonValue) -> dict[str, JsonValue]:
    args: dict[str, JsonValue] = {"order_id": ORDER, "amount_minor": 5000, "currency": "EUR"}
    args.update(overrides)
    return args


def _errors(tool_id: str, args: JsonValue) -> tuple[ArgError, ...]:
    with pytest.raises(ToolArgsError) as excinfo:
        validate_tool_call(tool_id, 1, args)
    return excinfo.value.errors


# --- a minimal JSON Schema checker for exactly the keywords the seed schemas use --------
# No jsonschema dependency. It asserts `format: uuid` (2020-12 treats format as an
# annotation by default, but the stored schema means it) and treats `pattern` with
# ECMA-262 `$` semantics (no match before a trailing newline). Unknown keywords fail.

_UUID_FORMAT = re.compile(r"[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}")
_KNOWN = {"$schema", "type", "properties", "required", "additionalProperties"}
_KNOWN_PROPERTY = {"type", "format", "minimum", "maximum", "pattern"}


def _schema_accepts(schema: dict[str, Any], value: object) -> bool:
    assert set(schema) <= _KNOWN, set(schema) - _KNOWN
    assert schema["type"] == "object" and schema["additionalProperties"] is False
    if not isinstance(value, dict):
        return False
    properties: dict[str, dict[str, Any]] = schema["properties"]
    if set(value) - set(properties) or set(schema["required"]) - set(value):
        return False
    return all(_property_accepts(properties[key], item) for key, item in value.items())


def _property_accepts(schema: dict[str, Any], value: object) -> bool:
    assert set(schema) <= _KNOWN_PROPERTY, set(schema) - _KNOWN_PROPERTY
    if schema["type"] == "integer":
        if type(value) is not int:
            return False
        return schema.get("minimum", value) <= value <= schema.get("maximum", value)
    assert schema["type"] == "string"
    if not isinstance(value, str):
        return False
    if schema.get("format") == "uuid" and not _UUID_FORMAT.fullmatch(value):
        return False
    pattern = schema.get("pattern")
    if pattern is not None:
        assert pattern.startswith("^") and pattern.endswith("$")
        return re.fullmatch(pattern[1:-1], value) is not None
    return True


REFUND_CASES: list[tuple[str, object]] = [
    ("valid", _refund()),
    ("min-amount", _refund(amount_minor=1)),
    ("max-amount", _refund(amount_minor=MAX_REFUND_MINOR)),
    ("upper-uuid", _refund(order_id=ORDER.upper())),
    ("zero", _refund(amount_minor=0)),
    ("negative", _refund(amount_minor=-1)),
    ("over-max", _refund(amount_minor=MAX_REFUND_MINOR + 1)),
    ("bool-amount", _refund(amount_minor=True)),
    ("string-amount", _refund(amount_minor="5000")),
    ("float-amount", {"order_id": ORDER, "amount_minor": 5000.0, "currency": "EUR"}),
    ("null-amount", _refund(amount_minor=None)),
    ("lower-currency", _refund(currency="eur")),
    ("mixed-currency", _refund(currency="Eur")),
    ("long-currency", _refund(currency="EURO")),
    ("short-currency", _refund(currency="EU")),
    ("currency-newline", _refund(currency="EUR\n")),
    ("currency-number", _refund(currency=978)),
    ("bad-uuid", _refund(order_id="not-a-uuid")),
    ("hex-uuid", _refund(order_id=ORDER.replace("-", ""))),
    ("braced-uuid", _refund(order_id="{" + ORDER + "}")),
    ("urn-uuid", _refund(order_id="urn:uuid:" + ORDER)),
    ("uuid-newline", _refund(order_id=ORDER + "\n")),
    ("extra-field", _refund(note="x")),
    ("missing-currency", {"order_id": ORDER, "amount_minor": 5000}),
    ("missing-order", {"amount_minor": 5000, "currency": "EUR"}),
    ("empty", {}),
    ("list", [ORDER]),
    ("null", None),
]

ORDERS_READ_CASES: list[tuple[str, object]] = [
    ("valid", {"order_id": ORDER}),
    ("upper-uuid", {"order_id": ORDER.upper()}),
    ("bad-uuid", {"order_id": "123"}),
    ("int-uuid", {"order_id": 123}),
    ("extra-field", {"order_id": ORDER, "amount_minor": 1}),
    ("empty", {}),
    ("string", ORDER),
]


@pytest.mark.parametrize(("case", "args"), REFUND_CASES, ids=[c for c, _ in REFUND_CASES])
def test_refund_model_accepts_exactly_what_the_seed_schema_accepts(case: str, args: Any) -> None:
    expected = _schema_accepts(REFUND_CREATE_SCHEMA, args)
    try:
        validate_tool_call("refund.create", 1, args)
        accepted = True
    except ToolArgsError:
        accepted = False
    assert accepted is expected
    assert accepted is case.startswith(("valid", "min-", "max-", "upper-"))


@pytest.mark.parametrize(("case", "args"), ORDERS_READ_CASES, ids=[c for c, _ in ORDERS_READ_CASES])
def test_orders_read_model_accepts_exactly_what_the_seed_schema_accepts(
    case: str, args: Any
) -> None:
    expected = _schema_accepts(ORDERS_READ_SCHEMA, args)
    try:
        validate_tool_call("orders.read", 1, args)
        accepted = True
    except ToolArgsError:
        accepted = False
    assert accepted is expected
    assert accepted is case.startswith(("valid", "upper-"))


def test_registry_matches_the_seeded_tool_definitions() -> None:
    assert set(TOOLS) == {(t.tool_id, t.version) for t in SEEDED_TOOLS}
    assert TOOLS[("refund.create", 1)] is RefundCreateArgsV1
    assert TOOLS[("orders.read", 1)] is OrdersReadArgsV1


def test_registry_is_read_only() -> None:
    with pytest.raises(TypeError):
        cast(Any, TOOLS)[("payments.send", 1)] = RefundCreateArgsV1


def test_valid_refund_is_typed() -> None:
    call = validate_tool_call("refund.create", 1, _refund(order_id=ORDER.upper()))
    assert call.tool_id == "refund.create" and call.version == 1
    assert isinstance(call.args, RefundCreateArgsV1)
    assert call.args.order_id == uuid.UUID(ORDER)
    assert (call.args.amount_minor, call.args.currency) == (5000, "EUR")


@pytest.mark.parametrize(
    ("tool_id", "version"),
    [
        ("payments.send", 1),
        ("refund.create", 2),
        ("orders.read", 2),
        ("refund.create", 0),
        ("Refund.Create", 1),
        ("", 1),
        ("refund.create", True),
    ],
)
def test_unknown_tool_or_version(tool_id: str, version: int) -> None:
    with pytest.raises(UnknownToolError):
        get_tool_model(tool_id, version)
    with pytest.raises(UnknownToolError):
        validate_tool_call(tool_id, version, _refund())


@pytest.mark.parametrize(
    ("args", "path", "code"),
    [
        (_refund(amount_minor=True), "amount_minor", "int_type"),
        (_refund(amount_minor="5000"), "amount_minor", "int_type"),
        (_refund(amount_minor=0), "amount_minor", "greater_than_equal"),
        (_refund(amount_minor=MAX_REFUND_MINOR + 1), "amount_minor", "less_than_equal"),
        (_refund(currency="eur"), "currency", "string_pattern_mismatch"),
        (_refund(order_id="nope"), "order_id", "uuid_format"),
        # Reported at the enclosing object: the unknown key's name is input, never echoed.
        (_refund(note="x"), "", "extra_forbidden"),
        ({"order_id": ORDER, "amount_minor": 1}, "currency", "missing"),
        ([1, 2], "", "model_type"),
    ],
)
def test_errors_carry_path_and_code(args: JsonValue, path: str, code: str) -> None:
    assert ArgError(path, code) in _errors("refund.create", args)


def test_errors_never_contain_submitted_values() -> None:
    marker = "MARKER-7f3a9"
    args = _refund(amount_minor=marker, currency=marker, order_id=marker)
    with pytest.raises(ToolArgsError) as excinfo:
        validate_tool_call("refund.create", 1, args)
    error = excinfo.value
    assert marker not in str(error)
    assert marker not in repr(error.errors)
    assert error.__cause__ is None and error.__suppress_context__
    assert {e.path for e in error.errors} == {"order_id", "amount_minor", "currency"}


def test_unknown_key_names_are_not_echoed_and_reported_once() -> None:
    marker = "MARKER-key-51c0"
    args = _refund(**{marker: 1, f"{marker}.b": 2})
    with pytest.raises(ToolArgsError) as excinfo:
        validate_tool_call("refund.create", 1, args)
    error = excinfo.value
    assert error.errors == (ArgError("", "extra_forbidden"),)
    assert marker not in str(error)


def test_models_are_frozen_and_strict_when_built_directly() -> None:
    args = RefundCreateArgsV1(order_id=uuid.UUID(ORDER), amount_minor=1, currency="EUR")
    with pytest.raises(ValidationError):
        args.amount_minor = 2
    with pytest.raises(ValidationError):
        RefundCreateArgsV1.model_validate(
            {"order_id": ORDER, "amount_minor": 1.0, "currency": "EUR"}
        )


def test_tool_call_rejects_args_of_another_tool() -> None:
    args = OrdersReadArgsV1(order_id=uuid.UUID(ORDER))
    assert ToolCall("orders.read", 1, args).args is args
    with pytest.raises(UnknownToolError):
        ToolCall("refund.create", 1, args)
    with pytest.raises(UnknownToolError):
        ToolCall("orders.read", 2, args)
