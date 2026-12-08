"""RFC 8785 JSON Canonicalization Scheme (JCS) for a float-free JSON subset, and SHA-256.

Used for policy document hashes and for action request fingerprints (ADR-002).

Implemented here rather than through a dependency because the subset we need is small
and fully specified by the RFC:

- objects: members sorted by their names compared as arrays of UTF-16 code units
  (RFC 8785 §3.2.3), no whitespace;
- strings: the ECMAScript `JSON.stringify` escaping that RFC 8785 §3.2.2.2 prescribes:
  `\\"`, `\\\\`, `\\b`, `\\f`, `\\n`, `\\r`, `\\t`, other code points below U+0020 as
  `\\u00xx` (lower-case hex), everything else, including non-ASCII, emitted as is;
- output encoded as UTF-8 (§3.2.4);
- literals `true`, `false`, `null`;
- integers as plain decimal, restricted to the I-JSON safe range ±(2**53 - 1) (RFC 7493
  §2.2). Inside that range the ECMAScript number serialization RFC 8785 uses is exactly
  the decimal form; outside it a JCS implementation would round, so we refuse instead.

Refused (NonCanonicalValueError): floats (money is integer minor units, and float
rendering is the hard part of JCS we deliberately do not need), integers outside the
safe range, non-string keys, strings with unpaired surrogates (not valid Unicode, no
UTF-8 encoding), and any non-JSON type.
"""

import hashlib

# JSON value without floats. bool is accepted (it is an int subtype in Python).
type JsonValue = bool | int | str | list[JsonValue] | dict[str, JsonValue] | None

MAX_SAFE_INTEGER = 2**53 - 1

_ESCAPES: dict[int, str] = {code: f"\\u{code:04x}" for code in range(0x20)}
_ESCAPES.update(
    {
        ord("\b"): "\\b",
        ord("\t"): "\\t",
        ord("\n"): "\\n",
        ord("\f"): "\\f",
        ord("\r"): "\\r",
        ord('"'): '\\"',
        ord("\\"): "\\\\",
    }
)


class NonCanonicalValueError(TypeError):
    """Raised for values that have no canonical form here (floats, non-str keys, …).

    The message names the location and the kind of problem, never the value itself.
    """


def _require_unicode(value: str, path: str) -> None:
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        raise NonCanonicalValueError(f"unpaired surrogate in string at {path}") from None


def _string(value: str, path: str) -> str:
    _require_unicode(value, path)
    return '"' + value.translate(_ESCAPES) + '"'


def _utf16_key(name: str) -> bytes:
    # Big-endian UTF-16 bytes compare exactly like sequences of UTF-16 code units.
    return name.encode("utf-16-be")


def _serialize(value: object, path: str, out: list[str]) -> None:
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        if not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
            raise NonCanonicalValueError(f"integer at {path} is outside ±(2**53 - 1)")
        out.append(str(int(value)))
    elif isinstance(value, str):
        out.append(_string(value, path))
    elif isinstance(value, float):
        raise NonCanonicalValueError(f"float at {path} is not allowed; use integer minor units")
    elif isinstance(value, list):
        out.append("[")
        for index, item in enumerate(value):
            if index:
                out.append(",")
            _serialize(item, f"{path}[{index}]", out)
        out.append("]")
    elif isinstance(value, dict):
        for key in value:
            if not isinstance(key, str):
                raise NonCanonicalValueError(f"non-string key at {path}")
            _require_unicode(key, path)
        out.append("{")
        for index, key in enumerate(sorted(value, key=_utf16_key)):
            if index:
                out.append(",")
            out.append(_string(key, path))
            out.append(":")
            _serialize(value[key], f"{path}.<member>", out)
        out.append("}")
    else:
        raise NonCanonicalValueError(f"unsupported type {type(value).__name__} at {path}")


def canonical_json(value: JsonValue) -> bytes:
    """Return the RFC 8785 canonical UTF-8 encoding of `value` (key order independent)."""
    out: list[str] = []
    _serialize(value, "$", out)
    return "".join(out).encode("utf-8")


def canonical_text(value: JsonValue) -> str:
    """`canonical_json` as text (what `action_requests.args_canonical` stores)."""
    return canonical_json(value).decode("utf-8")


def sha256_hex(value: JsonValue) -> str:
    """Lower-case hex SHA-256 of the canonical JSON encoding of `value`."""
    return hashlib.sha256(canonical_json(value)).hexdigest()
