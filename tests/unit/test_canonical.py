"""RFC 8785 (JCS) canonical JSON for the float-free subset, and SHA-256 over it.

Vectors marked "RFC 8785" are taken from the RFC; the numeric vectors that need floats
do not apply here (floats are refused) and are checked to be refused.

Non-ASCII characters are built with chr() and JSON escapes with `BS + "u..."`, so this
source file stays ASCII and no tool can silently decode an escape sequence in it.
"""

import hashlib
from typing import cast

import pytest

from agentguard.domain.canonical import (
    MAX_SAFE_INTEGER,
    JsonValue,
    NonCanonicalValueError,
    canonical_json,
    canonical_text,
    sha256_hex,
)
from agentguard.domain.strict_json import StrictJsonError, StrictJsonErrorCode, parse_strict_json
from agentguard.seed import DEMO_POLICY_DOCUMENT

BS = chr(0x5C)  # backslash
EURO = chr(0x20AC)
EMOJI = chr(0x1F600)  # UTF-16: D83D DE00
DALET = chr(0xFB33)
O_UMLAUT = chr(0xF6)
E_ACUTE = chr(0xE9)


def u(hex4: str) -> str:
    """The six-character JSON escape sequence for code unit `hex4`."""
    return BS + "u" + hex4


# RFC 8785 section 3.2.2 input, without its "numbers" member (outside our subset).
# The RFC's JSON string literal escapes U+20AC, U+000F, U+000A, "B", quote and backslash
# as backslash-u sequences, then has an escaped backslash, an escaped quote and "\/".
RFC_STRING_LITERAL = (
    '"' + u("20ac") + "$" + u("000F") + u("000a") + "A'" + u("0042") + u("0022") + u("005c")
    + BS + BS + BS + '"' + BS + '/"'
)  # fmt: skip
RFC_STRING_INPUT = (
    '{\n  "string": ' + RFC_STRING_LITERAL + ',\n  "literals": [null, true, false]\n}'
).encode("ascii")
# Expected: {"literals":[null,true,false],"string":"<EURO>$\u000f\nA'B\"\\\\\"/"}
RFC_STRING_OUTPUT = (
    '{"literals":[null,true,false],"string":"'
    + EURO + "$" + u("000f") + BS + "nA'B" + BS + '"' + BS + BS + BS + BS + BS + '"/"}'
)  # fmt: skip

RFC_NUMBERS_INPUT = (
    b'{"numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001]}'
)

# RFC 8785 section 3.2.3: members sorted by UTF-16 code units. The emoji (U+1F600, the
# surrogate pair D83D DE00) sorts *before* U+FB33, unlike in code point order.
RFC_SORTING_INPUT: dict[str, JsonValue] = {
    EURO: "Euro Sign",
    "\r": "Carriage Return",
    DALET: "Hebrew Letter Dalet With Dagesh",
    "1": "One",
    EMOJI: "Emoji: Grinning Face",
    chr(0x80): "Control",
    O_UMLAUT: "Latin Small Letter O With Diaeresis",
}
RFC_SORTED_KEYS = ["\r", "1", chr(0x80), O_UMLAUT, EURO, EMOJI, DALET]


def test_rfc8785_string_and_literal_vector() -> None:
    parsed = parse_strict_json(RFC_STRING_INPUT, 4096)
    assert isinstance(parsed, dict)
    assert parsed["string"] == EURO + "$" + chr(0x0F) + "\nA'B" + '"' + BS + BS + '"/'
    assert canonical_json(parsed) == RFC_STRING_OUTPUT.encode("utf-8")


def test_rfc8785_number_vector_is_outside_the_subset() -> None:
    with pytest.raises(StrictJsonError) as excinfo:
        parse_strict_json(RFC_NUMBERS_INPUT, 4096)
    assert excinfo.value.code is StrictJsonErrorCode.FLOAT_NOT_ALLOWED


def test_rfc8785_sorting_vector_uses_utf16_code_units() -> None:
    members = (
        canonical_text(key) + ":" + canonical_text(RFC_SORTING_INPUT[key])
        for key in RFC_SORTED_KEYS
    )
    assert canonical_text(RFC_SORTING_INPUT) == "{" + ",".join(members) + "}"
    # The RFC's escaped form of the first key.
    assert canonical_text(RFC_SORTING_INPUT).startswith('{"' + BS + 'r":"Carriage Return"')
    # Code point order would differ exactly in the non-BMP case.
    assert sorted(RFC_SORTING_INPUT) != RFC_SORTED_KEYS


@pytest.mark.parametrize(
    ("keys", "expected_order"),
    [
        # Supplementary-plane keys (lead surrogates D800-DBFF) sort before U+E000-U+FFFF.
        ([chr(0xFFFF), chr(0x10000)], [chr(0x10000), chr(0xFFFF)]),
        (
            [chr(0xE000), chr(0x10FFFF), chr(0xD7FF)],
            [chr(0xD7FF), chr(0x10FFFF), chr(0xE000)],
        ),
        ([EMOJI, DALET, chr(0x1F601)], [EMOJI, chr(0x1F601), DALET]),
        # Prefixes first; plain ASCII order otherwise.
        (["ab", "a", "B", "_"], ["B", "_", "a", "ab"]),
    ],
)
def test_non_bmp_key_ordering(keys: list[str], expected_order: list[str]) -> None:
    value: dict[str, JsonValue] = {key: 0 for key in keys}
    expected = "{" + ",".join(f'"{key}":0' for key in expected_order) + "}"
    assert canonical_text(value) == expected


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        # RFC 8785 Appendix B, the integer-valued rows inside the I-JSON range.
        (0, "0"),
        (9007199254740991, "9007199254740991"),  # 433fffffffffffff
        (-9007199254740991, "-9007199254740991"),
        (1, "1"),
        (-1, "-1"),
        (5000, "5000"),
        (True, "true"),
        (False, "false"),
        (None, "null"),
        ([], "[]"),
        ({}, "{}"),
        ([1, [2, {}], {"a": []}], '[1,[2,{}],{"a":[]}]'),
    ],
)
def test_scalars_and_containers(value: JsonValue, expected: str) -> None:
    assert canonical_json(value) == expected.encode("utf-8")


@pytest.mark.parametrize("value", [MAX_SAFE_INTEGER + 1, -MAX_SAFE_INTEGER - 1, 10**21])
def test_integers_outside_the_safe_range_are_refused(value: int) -> None:
    # A JCS implementation prints numbers through IEEE 754 doubles; beyond the I-JSON
    # range that can round, so these have no unambiguous canonical form here.
    with pytest.raises(NonCanonicalValueError):
        canonical_json(value)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ('"', '"' + BS + '""'),
        (BS, '"' + BS + BS + '"'),
        ("\b\t\n\f\r", '"' + BS + "b" + BS + "t" + BS + "n" + BS + "f" + BS + 'r"'),
        (chr(0) + chr(1) + chr(0x1F), '"' + u("0000") + u("0001") + u("001f") + '"'),
        (chr(0x0B), '"' + u("000b") + '"'),
        ("/", '"/"'),  # solidus is not escaped
        (chr(0x7F), '"' + chr(0x7F) + '"'),  # DEL is not a JSON control character
        (chr(0x2028) + chr(0x2029), '"' + chr(0x2028) + chr(0x2029) + '"'),
        (E_ACUTE + EURO + EMOJI, '"' + E_ACUTE + EURO + EMOJI + '"'),
    ],
)
def test_string_escaping(text: str, expected: str) -> None:
    assert canonical_text(text) == expected


def test_output_is_raw_utf8_not_ascii_escaped() -> None:
    assert canonical_json({"name": "caf" + E_ACUTE}) == b'{"name":"caf\xc3\xa9"}'
    assert canonical_json(EMOJI) == b'"\xf0\x9f\x98\x80"'


def test_canonical_json_is_compact_and_sorted() -> None:
    assert canonical_json({"b": 1, "a": [True, None, "x"]}) == b'{"a":[true,null,"x"],"b":1}'


def test_hash_is_independent_of_key_order() -> None:
    forward: dict[str, JsonValue] = {"a": 1, "b": {"c": 2, "d": [3, 4]}}
    reverse: dict[str, JsonValue] = {"b": {"d": [3, 4], "c": 2}, "a": 1}

    assert sha256_hex(forward) == sha256_hex(reverse)


def test_hash_depends_on_list_order_and_values() -> None:
    assert sha256_hex({"a": [1, 2]}) != sha256_hex({"a": [2, 1]})
    assert sha256_hex({"a": 5000}) != sha256_hex({"a": 5001})
    assert sha256_hex({"a": "1"}) != sha256_hex({"a": 1})


def test_hash_is_sha256_of_the_canonical_bytes() -> None:
    assert sha256_hex({"a": 1}) == hashlib.sha256(b'{"a":1}').hexdigest()
    assert sha256_hex({"a": 1}) == (
        "015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"
    )


def test_demo_policy_hash_is_stable_and_order_independent() -> None:
    reordered: dict[str, JsonValue] = dict(reversed(list(DEMO_POLICY_DOCUMENT.items())))

    digest = sha256_hex(DEMO_POLICY_DOCUMENT)

    assert digest == sha256_hex(reordered)
    assert len(digest) == 64
    assert digest == digest.lower()


def test_demo_policy_hash_is_pinned() -> None:
    # Pinned on purpose: any change to the demo policy (or to the canonical form) changes
    # the stored v1 hash, and existing dev databases then need `docker compose down -v`.
    # TASK-006 added the orders.read allow rule. TASK-007a switched to RFC 8785: for this
    # ASCII-only, integer-only document the previous form (sorted keys, compact
    # separators, ASCII escaping) and JCS produce identical bytes, so the hash is the same.
    assert sha256_hex(DEMO_POLICY_DOCUMENT) == (
        "06c1c14c4f367cb57b0570190a4a93f5aa303357ce0761dab90871e20983213b"
    )


@pytest.mark.parametrize(
    "value",
    [
        {"amount": 50.0},
        {"nested": [1, {"x": 0.1}]},
        {"nan": float("nan")},
        ("a", "tuple"),
        {"set": {1}},
        b"bytes",
    ],
)
def test_non_json_values_are_rejected(value: object) -> None:
    with pytest.raises(NonCanonicalValueError):
        canonical_json(cast(JsonValue, value))


def test_non_string_keys_are_rejected() -> None:
    with pytest.raises(NonCanonicalValueError):
        canonical_json(cast(JsonValue, {1: "x"}))


@pytest.mark.parametrize(
    "value",
    [
        chr(0xD800),
        {"k": "a" + chr(0xDFFF) + "b"},
        {chr(0xDC00): 1},
        ["ok", chr(0xD83D)],
    ],
)
def test_unpaired_surrogates_are_rejected(value: JsonValue) -> None:
    with pytest.raises(NonCanonicalValueError):
        canonical_json(value)


def test_error_messages_never_contain_keys_or_values() -> None:
    marker = "MARKER-c4n0n"
    for bad in (
        {marker: 1.5},
        {marker: {marker: chr(0xD800)}},
        {"x": [marker, 2**60]},
    ):
        with pytest.raises(NonCanonicalValueError) as excinfo:
            canonical_json(cast(JsonValue, bad))
        assert marker not in str(excinfo.value)
