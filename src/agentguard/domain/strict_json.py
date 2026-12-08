"""Strict JSON parsing for untrusted request bodies and stored documents (T4).

`parse_strict_json` accepts only a subset of JSON that has exactly one meaning:

- the body is at most `max_bytes` long (checked before anything else);
- UTF-8 only: a byte-order mark or any invalid UTF-8 sequence is rejected, and so are
  strings with unpaired surrogate escapes (they have no UTF-8 encoding);
- object keys are unique (a duplicate key is ambiguous: the stdlib keeps the last one);
- `NaN`, `Infinity` and `-Infinity` are rejected (not JSON, and no canonical form);
- every number with a fraction or exponent is rejected: money is integer minor units;
- containers nest at most `max_depth` levels, checked by a linear scan *before* the
  recursive parser runs, so deep input cannot exhaust the stack.

Errors carry a stable machine code only, never a fragment of the input.
"""

import json
from enum import StrEnum
from typing import NoReturn

from agentguard.domain.canonical import JsonValue

DEFAULT_MAX_DEPTH = 32

_UTF8_BOM = b"\xef\xbb\xbf"


class StrictJsonErrorCode(StrEnum):
    TOO_LARGE = "TOO_LARGE"
    INVALID_ENCODING = "INVALID_ENCODING"
    INVALID_JSON = "INVALID_JSON"
    DUPLICATE_KEY = "DUPLICATE_KEY"
    NON_FINITE_NUMBER = "NON_FINITE_NUMBER"
    FLOAT_NOT_ALLOWED = "FLOAT_NOT_ALLOWED"
    TOO_DEEP = "TOO_DEEP"


class StrictJsonError(Exception):
    """Input rejected by the strict parser; `code` is safe to show to the caller."""

    def __init__(self, code: StrictJsonErrorCode) -> None:
        super().__init__(code.value)
        self.code = code


def _reject_constant(_name: str) -> NoReturn:
    raise StrictJsonError(StrictJsonErrorCode.NON_FINITE_NUMBER)


def _reject_float(_literal: str) -> NoReturn:
    raise StrictJsonError(StrictJsonErrorCode.FLOAT_NOT_ALLOWED)


def _unique_object(pairs: list[tuple[str, JsonValue]]) -> dict[str, JsonValue]:
    result: dict[str, JsonValue] = {}
    for key, value in pairs:
        if key in result:
            raise StrictJsonError(StrictJsonErrorCode.DUPLICATE_KEY)
        result[key] = value
    return result


def _max_nesting(text: str) -> int:
    """Deepest container nesting, ignoring brackets inside strings. Linear, no recursion."""
    depth = deepest = 0
    in_string = escaped = False
    for char in text:
        if in_string:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == '"':
                in_string = False
        elif char == '"':
            in_string = True
        elif char in "[{":
            depth += 1
            deepest = max(deepest, depth)
        elif char in "]}":
            depth -= 1
    return deepest


def _check_strings(value: object) -> JsonValue:
    """Narrow the parser's output to JsonValue and reject unencodable strings.

    Only called after the depth check, so recursion is bounded by `max_depth`.
    """
    if value is None or isinstance(value, bool | int):
        return value
    if isinstance(value, str):
        _require_utf8(value)
        return value
    if isinstance(value, list):
        return [_check_strings(item) for item in value]
    if isinstance(value, dict):
        checked: dict[str, JsonValue] = {}
        for key, item in value.items():
            _require_utf8(key)
            checked[key] = _check_strings(item)
        return checked
    # Unreachable with the hooks above (floats are rejected while parsing).
    raise StrictJsonError(StrictJsonErrorCode.INVALID_JSON)


def _require_utf8(value: str) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise StrictJsonError(StrictJsonErrorCode.INVALID_ENCODING) from None


def parse_strict_json(
    raw: bytes, max_bytes: int, *, max_depth: int = DEFAULT_MAX_DEPTH
) -> JsonValue:
    """Parse `raw` as strict JSON (see module docstring) or raise StrictJsonError."""
    if max_bytes < 1 or max_depth < 1:
        raise ValueError("max_bytes and max_depth must be positive")
    if len(raw) > max_bytes:
        raise StrictJsonError(StrictJsonErrorCode.TOO_LARGE)
    if raw.startswith(_UTF8_BOM):
        raise StrictJsonError(StrictJsonErrorCode.INVALID_ENCODING)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise StrictJsonError(StrictJsonErrorCode.INVALID_ENCODING) from None
    if _max_nesting(text) > max_depth:
        raise StrictJsonError(StrictJsonErrorCode.TOO_DEEP)
    try:
        parsed: object = json.loads(
            text,
            object_pairs_hook=_unique_object,
            parse_constant=_reject_constant,
            parse_float=_reject_float,
        )
    except StrictJsonError:
        raise
    except (ValueError, RecursionError):
        # JSONDecodeError, over-long integer literals (int max str digits), or a nesting
        # the scan above did not see because the text is not valid JSON anyway.
        raise StrictJsonError(StrictJsonErrorCode.INVALID_JSON) from None
    return _check_strings(parsed)
