from typing import cast

import pytest

from agentguard.domain.canonical import (
    JsonValue,
    NonCanonicalValueError,
    canonical_json,
    sha256_hex,
)
from agentguard.seed import DEMO_POLICY_DOCUMENT


def test_canonical_json_is_compact_and_sorted() -> None:
    assert canonical_json({"b": 1, "a": [True, None, "x"]}) == b'{"a":[true,null,"x"],"b":1}'


def test_hash_is_independent_of_key_order() -> None:
    forward: dict[str, JsonValue] = {"a": 1, "b": {"c": 2, "d": [3, 4]}}
    reverse: dict[str, JsonValue] = {"b": {"d": [3, 4], "c": 2}, "a": 1}

    assert sha256_hex(forward) == sha256_hex(reverse)


def test_hash_depends_on_list_order_and_values() -> None:
    assert sha256_hex({"a": [1, 2]}) != sha256_hex({"a": [2, 1]})
    assert sha256_hex({"a": 5000}) != sha256_hex({"a": 5001})


def test_hash_is_stable_known_value() -> None:
    # sha256(b'{"a":1}') — pins the canonical form so an accidental change is caught.
    assert sha256_hex({"a": 1}) == (
        "015abd7f5cc57a2dd94b7590f04ad8084273905ee33ec5cebeae62276a97f862"
    )


def test_demo_policy_hash_is_stable_and_order_independent() -> None:
    reordered: dict[str, JsonValue] = dict(reversed(list(DEMO_POLICY_DOCUMENT.items())))

    digest = sha256_hex(DEMO_POLICY_DOCUMENT)

    assert digest == sha256_hex(DEMO_POLICY_DOCUMENT)
    assert digest == sha256_hex(reordered)
    assert len(digest) == 64
    assert digest == digest.lower()


def test_demo_policy_hash_is_pinned() -> None:
    # Pinned on purpose: any change to the demo policy (or to the canonical form) changes
    # the stored v1 hash, and existing dev databases then need `docker compose down -v`.
    # TASK-006 added the orders.read allow rule.
    assert sha256_hex(DEMO_POLICY_DOCUMENT) == (
        "06c1c14c4f367cb57b0570190a4a93f5aa303357ce0761dab90871e20983213b"
    )


@pytest.mark.parametrize(
    "value",
    [
        {"amount": 50.0},
        {"nested": [1, {"x": 0.1}]},
        {"nan": float("nan")},
    ],
)
def test_floats_are_rejected(value: object) -> None:
    with pytest.raises(NonCanonicalValueError):
        canonical_json(cast(JsonValue, value))


def test_non_string_keys_are_rejected() -> None:
    with pytest.raises(NonCanonicalValueError):
        canonical_json(cast(JsonValue, {1: "x"}))
