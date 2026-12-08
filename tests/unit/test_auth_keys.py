"""Unit tests for API key format, parsing, hashing and the Principal value object."""

import dataclasses
import hashlib
import uuid

import pytest

from agentguard.auth.keys import (
    KEY_LENGTH,
    PREFIX_LENGTH,
    SECRET_LENGTH,
    ApiKey,
    InvalidKeyError,
    generate_key,
    hash_key,
    is_valid_prefix,
    key_matches,
    parse_key,
)
from agentguard.auth.principal import Principal, PrincipalType

# Synthetic, structurally valid parts (not issued anywhere).
PREFIX = "abc123def456"
SECRET = "A" * 20 + "_-" + "b9" * 10 + "z"
VALID = f"ag_{PREFIX}_{SECRET}"


def test_fixture_key_has_the_documented_shape() -> None:
    assert len(PREFIX) == PREFIX_LENGTH
    assert len(SECRET) == SECRET_LENGTH
    assert len(VALID) == KEY_LENGTH == 59


def test_generated_key_round_trips_through_the_parser() -> None:
    key = generate_key()

    assert parse_key(key.value) == key
    assert key.value.startswith("ag_")
    assert len(key.prefix) == PREFIX_LENGTH
    assert len(key.secret) == SECRET_LENGTH


def test_generated_keys_are_unique() -> None:
    keys = {generate_key().value for _ in range(200)}
    prefixes = {k[3:15] for k in keys}
    assert len(keys) == 200
    assert len(prefixes) == 200


def test_parse_valid_key_with_underscores_and_dashes_in_secret() -> None:
    key = parse_key(VALID)

    assert key.prefix == PREFIX
    assert key.secret == SECRET
    assert key.value == VALID


@pytest.mark.parametrize(
    "value",
    [
        pytest.param("", id="empty"),
        pytest.param(f"ag_{PREFIX[:-1]}_{SECRET}", id="prefix-too-short"),
        pytest.param(f"ag_{PREFIX}x_{SECRET}", id="prefix-too-long"),
        pytest.param(f"ag_{PREFIX[:-1]}_{SECRET}A", id="prefix-short-secret-long-same-length"),
        pytest.param(f"ag_{PREFIX}_{SECRET[:-1]}", id="secret-too-short"),
        pytest.param(f"ag_{PREFIX}_{SECRET}A", id="secret-too-long"),
        pytest.param(f"ag_{PREFIX}", id="missing-secret"),
        pytest.param(f"ag_{PREFIX}_", id="empty-secret"),
        pytest.param(f"ag__{SECRET}", id="missing-prefix"),
        pytest.param(f"{PREFIX}_{SECRET}", id="missing-scheme"),
        pytest.param(f"ag{PREFIX}_{SECRET}", id="missing-first-separator"),
        pytest.param(f"ag_{PREFIX}{SECRET}", id="missing-second-separator"),
        pytest.param(f"ag__{PREFIX}_{SECRET}", id="extra-underscore-after-scheme"),
        pytest.param(f"ag_{PREFIX}__{SECRET}", id="extra-underscore-before-secret"),
        pytest.param(f"ag_{PREFIX}_{SECRET}_", id="extra-trailing-underscore"),
        pytest.param(f"ag_{PREFIX[:6]}_{PREFIX[6:]}_{SECRET[1:]}", id="underscore-in-prefix"),
        pytest.param(f"ag_{PREFIX}_{SECRET}_extra", id="extra-part"),
        pytest.param(f"AG_{PREFIX}_{SECRET}", id="uppercase-scheme"),
        pytest.param(f"sk_{PREFIX}_{SECRET}", id="wrong-scheme"),
        pytest.param(f"ag_{PREFIX.upper()}_{SECRET}", id="uppercase-prefix"),
        pytest.param(f"ag_abc123-ef456_{SECRET}", id="dash-in-prefix"),
        pytest.param(f"ag_{PREFIX}_{SECRET[:-1]}=", id="base64-padding"),
        pytest.param(f"ag_{PREFIX}_{SECRET[:-1]}+", id="non-urlsafe-char"),
        pytest.param(f"ag_abc123déf45_{SECRET}", id="non-ascii-prefix"),
        pytest.param(f"ag_{PREFIX}_{SECRET[:-1]}é", id="non-ascii-secret"),
        pytest.param(f"ag_{PREFIX}_{SECRET[:-1]}٣", id="non-ascii-digit-secret"),
        pytest.param(f"ag_abc123def45٣_{SECRET}", id="non-ascii-digit-prefix"),
        pytest.param(f" {VALID}", id="leading-space"),
        pytest.param(f"{VALID}\n", id="trailing-newline"),
        pytest.param(f"{VALID[:-1]}\n", id="newline-in-place-of-last-char"),
        pytest.param(f"ag_{PREFIX}_{SECRET[:-1]} ", id="space-in-secret"),
    ],
)
def test_parse_rejects_malformed_keys(value: str) -> None:
    with pytest.raises(InvalidKeyError):
        parse_key(value)


def test_invalid_key_error_does_not_carry_the_value() -> None:
    bad = f"ag_{PREFIX}_{SECRET}X"
    with pytest.raises(InvalidKeyError) as excinfo:
        parse_key(bad)
    assert bad not in str(excinfo.value)
    assert SECRET not in repr(excinfo.value)


def test_api_key_repr_hides_the_secret() -> None:
    key = parse_key(VALID)
    assert SECRET not in repr(key)
    assert SECRET not in str(key)
    assert PREFIX in repr(key)


@pytest.mark.parametrize(
    ("value", "valid"),
    [
        (PREFIX, True),
        (PREFIX[:-1], False),
        (PREFIX + "a", False),
        (PREFIX.upper(), False),
        ("abc123def45_", False),
        ("abc123def45é", False),
    ],
)
def test_is_valid_prefix(value: str, valid: bool) -> None:
    assert is_valid_prefix(value) is valid


def test_hash_is_sha256_hex_of_the_full_key() -> None:
    key = parse_key(VALID)
    digest = hash_key(key)

    assert digest == hashlib.sha256(VALID.encode("ascii")).hexdigest()
    assert len(digest) == 64
    assert digest == digest.lower()
    assert all(c in "0123456789abcdef" for c in digest)


def test_key_matches_its_own_hash() -> None:
    key = generate_key()
    assert key_matches(key, hash_key(key)) is True


def test_key_with_wrong_secret_does_not_match() -> None:
    key = generate_key()
    other = ApiKey(prefix=key.prefix, secret=generate_key().secret)
    assert key_matches(other, hash_key(key)) is False


def test_unknown_prefix_never_matches() -> None:
    assert key_matches(generate_key(), None) is False


def test_unknown_prefix_still_hashes_the_key(monkeypatch: pytest.MonkeyPatch) -> None:
    import agentguard.auth.keys as keys_module

    calls: list[ApiKey] = []
    real_hash_key = keys_module.hash_key

    def spy(key: ApiKey) -> str:
        calls.append(key)
        return real_hash_key(key)

    monkeypatch.setattr(keys_module, "hash_key", spy)
    key = generate_key()

    assert keys_module.key_matches(key, None) is False
    assert calls == [key]


def _principal() -> Principal:
    return Principal(
        tenant_id=uuid.uuid4(),
        tenant_slug="acme",
        principal_type=PrincipalType.AGENT,
        principal_id=uuid.uuid4(),
        name="support-bot",
    )


@pytest.mark.parametrize("field_name", [f.name for f in dataclasses.fields(Principal)])
def test_principal_is_immutable(field_name: str) -> None:
    principal = _principal()
    with pytest.raises(dataclasses.FrozenInstanceError):
        setattr(principal, field_name, "changed")


def test_principal_rejects_new_attributes() -> None:
    principal = _principal()
    attribute = "extra"
    with pytest.raises((AttributeError, TypeError)):
        setattr(principal, attribute, "x")
