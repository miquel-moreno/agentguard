import pytest

from agentguard.domain.strict_json import (
    DEFAULT_MAX_DEPTH,
    StrictJsonError,
    StrictJsonErrorCode,
    parse_strict_json,
)

LIMIT = 4096


def _code(raw: bytes, max_bytes: int = LIMIT, **kwargs: int) -> StrictJsonErrorCode:
    with pytest.raises(StrictJsonError) as excinfo:
        parse_strict_json(raw, max_bytes, **kwargs)
    return excinfo.value.code


def test_valid_document_round_trips() -> None:
    raw = b'{"order_id": "x", "amount_minor": 5000, "tags": [true, null, -1, "\\u00e9"]}'
    assert parse_strict_json(raw, LIMIT) == {
        "order_id": "x",
        "amount_minor": 5000,
        "tags": [True, None, -1, "é"],
    }


@pytest.mark.parametrize("raw", [b"0", b'"s"', b"null", b"[]", b"{}", b"-0"])
def test_scalars_and_empty_containers_are_accepted(raw: bytes) -> None:
    parse_strict_json(raw, LIMIT)


@pytest.mark.parametrize(
    "raw",
    [b'{"a": 1, "a": 2}', b'{"a": 1, "a": 1}', b'[{"x": {"k": 1, "k": 1}}]'],
    ids=["different-values", "same-values", "nested"],
)
def test_duplicate_keys_are_rejected(raw: bytes) -> None:
    assert _code(raw) is StrictJsonErrorCode.DUPLICATE_KEY


@pytest.mark.parametrize("literal", [b"NaN", b"Infinity", b"-Infinity"])
def test_non_finite_constants_are_rejected(literal: bytes) -> None:
    assert _code(b'{"amount_minor": ' + literal + b"}") is StrictJsonErrorCode.NON_FINITE_NUMBER


@pytest.mark.parametrize("literal", [b"50.0", b"49.99", b"5e3", b"5E+3", b"-0.0", b"1e-2"])
def test_float_and_exponent_literals_are_rejected(literal: bytes) -> None:
    assert _code(b'{"amount_minor": ' + literal + b"}") is StrictJsonErrorCode.FLOAT_NOT_ALLOWED


def test_float_inside_a_string_is_just_a_string() -> None:
    assert parse_strict_json(b'{"note": "49.99"}', LIMIT) == {"note": "49.99"}


def test_depth_limit_is_inclusive() -> None:
    at_limit = b"[" * DEFAULT_MAX_DEPTH + b"]" * DEFAULT_MAX_DEPTH
    parse_strict_json(at_limit, LIMIT)
    over = b"[" * (DEFAULT_MAX_DEPTH + 1) + b"]" * (DEFAULT_MAX_DEPTH + 1)
    assert _code(over) is StrictJsonErrorCode.TOO_DEEP


def test_mixed_object_and_array_nesting_counts() -> None:
    assert _code(b'{"a": [{"b": [1]}]}', max_depth=3) is StrictJsonErrorCode.TOO_DEEP
    assert parse_strict_json(b'{"a": [{"b": 1}]}', LIMIT, max_depth=3) == {"a": [{"b": 1}]}


def test_brackets_inside_strings_do_not_count_towards_depth() -> None:
    raw = b'{"s": "[[[[[[{{{{ \\" ]]]"}'
    assert parse_strict_json(raw, LIMIT, max_depth=1) == {"s": '[[[[[[{{{{ " ]]]'}


def test_very_deep_input_is_rejected_without_recursion_error() -> None:
    depth = 100_000
    assert _code(b"[" * depth + b"]" * depth, max_bytes=depth * 2) is StrictJsonErrorCode.TOO_DEEP


def test_size_limit_is_checked_before_parsing() -> None:
    # Not valid JSON: TOO_LARGE proves the size check ran first.
    assert _code(b"{" * (LIMIT + 1)) is StrictJsonErrorCode.TOO_LARGE
    exact = b'"' + b"a" * (LIMIT - 2) + b'"'
    assert parse_strict_json(exact, LIMIT) == "a" * (LIMIT - 2)


def test_utf8_bom_is_rejected() -> None:
    assert _code(b'\xef\xbb\xbf{"a": 1}') is StrictJsonErrorCode.INVALID_ENCODING


@pytest.mark.parametrize(
    "raw",
    [
        b'{"a": "\xff"}',  # invalid byte
        b'{"a": "\xc3"}',  # truncated sequence
        '{"a": 1}'.encode("utf-16"),  # UTF-16 with BOM
        b'{"a": "\xe9t\xe9"}',  # latin-1
    ],
)
def test_non_utf8_is_rejected(raw: bytes) -> None:
    assert _code(raw) is StrictJsonErrorCode.INVALID_ENCODING


def test_utf16_without_bom_is_rejected_as_invalid_json() -> None:
    # Bytes like b'{\x00"\x00…' are valid UTF-8 (NUL is a code point), but NUL is not
    # JSON whitespace, so the text is still rejected.
    assert _code('{"a": 1}'.encode("utf-16-le")) is StrictJsonErrorCode.INVALID_JSON


@pytest.mark.parametrize("raw", [b'{"a": "\\ud800"}', b'{"\\udfff": 1}'], ids=["value", "key"])
def test_unpaired_surrogate_escapes_are_rejected(raw: bytes) -> None:
    assert _code(raw) is StrictJsonErrorCode.INVALID_ENCODING


@pytest.mark.parametrize(
    "raw",
    [b"", b"{", b"{'a': 1}", b'{"a": 1,}', b"[1] [2]", b"01", b"+1", b'{"a": 1} x', b"]["],
)
def test_malformed_json_is_rejected(raw: bytes) -> None:
    assert _code(raw) is StrictJsonErrorCode.INVALID_JSON


def test_overlong_integer_literal_is_invalid_not_a_crash() -> None:
    assert _code(b"9" * 5000, max_bytes=10_000) is StrictJsonErrorCode.INVALID_JSON


def test_error_message_is_the_code_only() -> None:
    with pytest.raises(StrictJsonError) as excinfo:
        parse_strict_json(b'{"secret-value": 1, "secret-value": 2}', LIMIT)
    assert str(excinfo.value) == "DUPLICATE_KEY"
    assert excinfo.value.__cause__ is None


@pytest.mark.parametrize(("max_bytes", "max_depth"), [(0, 32), (10, 0)])
def test_limits_must_be_positive(max_bytes: int, max_depth: int) -> None:
    with pytest.raises(ValueError, match="positive"):
        parse_strict_json(b"1", max_bytes, max_depth=max_depth)
