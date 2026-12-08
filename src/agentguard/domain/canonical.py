"""Canonical JSON and SHA-256 hashing of JSON documents (policy documents for now).

TODO(T-007): replace with RFC 8785 (JSON Canonicalization Scheme) as required by
ADR-002 for request fingerprints, and re-hash stored policy versions in a migration.
Until then the canonical form is `json.dumps(sort_keys=True, separators=(",", ":"))`
encoded as UTF-8. Floats are rejected outright: money is integer minor units and float
rendering is exactly where ad-hoc canonicalisation and RFC 8785 disagree.
"""

import hashlib
import json

# JSON value without floats. bool is accepted (it is an int subtype in Python).
type JsonValue = bool | int | str | list[JsonValue] | dict[str, JsonValue] | None


class NonCanonicalValueError(TypeError):
    """Raised for values that have no canonical form here (floats, non-str keys, …)."""


def _check(value: object, path: str) -> None:
    if value is None or isinstance(value, bool | int | str):
        return
    if isinstance(value, float):
        raise NonCanonicalValueError(f"float at {path} is not allowed; use integer minor units")
    if isinstance(value, list):
        for index, item in enumerate(value):
            _check(item, f"{path}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise NonCanonicalValueError(f"non-string key {key!r} at {path}")
            _check(item, f"{path}.{key}")
        return
    raise NonCanonicalValueError(f"unsupported type {type(value).__name__} at {path}")


def canonical_json(value: JsonValue) -> bytes:
    """Return the canonical UTF-8 JSON encoding of `value` (key order independent)."""
    _check(value, "$")
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def sha256_hex(value: JsonValue) -> str:
    """Lower-case hex SHA-256 of the canonical JSON encoding of `value`."""
    return hashlib.sha256(canonical_json(value)).hexdigest()
