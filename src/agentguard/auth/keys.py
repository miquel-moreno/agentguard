"""API key format, parsing and hashing. Pure: no I/O, no logging.

Format: ``ag_<prefix>_<secret>``

- ``prefix``: 12 random characters from ``[a-z0-9]``. Not secret; stored in clear and
  used to look up the credential row.
- ``secret``: ``secrets.token_urlsafe(32)``, i.e. 32 CSPRNG bytes in unpadded base64url,
  always 43 characters from ``[A-Za-z0-9_-]`` (256 bits).

The secret alphabet contains ``_``, so the parser matches fixed lengths instead of
splitting on underscores. Any deviation (length, alphabet, separators, non-ASCII,
surrounding whitespace) is invalid.

Storage: only ``key_prefix`` and ``key_hash = sha256(full key)`` (lowercase hex) are
stored. A fast, unsalted hash is appropriate here because the key carries 256 bits from
a CSPRNG: guessing or precomputing it is infeasible no matter how fast the hash is.
Passwords are low-entropy and human-chosen, so they need a slow, salted KDF
(argon2id, scrypt, bcrypt) instead; never reuse this function for passwords.

The plaintext key exists only in memory at issuance (shown once) and in the incoming
request. ``ApiKey`` hides the secret from ``repr`` so it cannot leak through logging of
the object by accident.
"""

import hashlib
import hmac
import re
import secrets
from dataclasses import dataclass, field

KEY_SCHEME = "ag"
PREFIX_LENGTH = 12
SECRET_BYTES = 32
SECRET_LENGTH = 43  # len(base64url(32 bytes)) without padding
KEY_LENGTH = len(KEY_SCHEME) + 1 + PREFIX_LENGTH + 1 + SECRET_LENGTH

_PREFIX_ALPHABET = "abcdefghijklmnopqrstuvwxyz0123456789"
# Explicit ASCII ranges (never \w or \d, which match non-ASCII letters and digits).
PREFIX_PATTERN = re.compile(r"[a-z0-9]{12}")
_KEY_PATTERN = re.compile(r"ag_([a-z0-9]{12})_([A-Za-z0-9_-]{43})")

# Compared against when the prefix is unknown, so hashing and comparison always run.
# No real key hashes to this value (it would need a SHA-256 preimage of all zeros).
_UNKNOWN_PREFIX_HASH = "0" * 64


class InvalidKeyError(ValueError):
    """The presented value is not a well-formed API key. Never carries the value."""

    def __init__(self) -> None:
        super().__init__("malformed API key")


@dataclass(frozen=True, slots=True)
class ApiKey:
    prefix: str
    secret: str = field(repr=False)

    @property
    def value(self) -> str:
        """The full key as handed to the client: ``ag_<prefix>_<secret>``."""
        return f"{KEY_SCHEME}_{self.prefix}_{self.secret}"


def generate_key() -> ApiKey:
    prefix = "".join(secrets.choice(_PREFIX_ALPHABET) for _ in range(PREFIX_LENGTH))
    secret = secrets.token_urlsafe(SECRET_BYTES)
    # Round-trip through the strict parser so a generated key is always a parseable key.
    return parse_key(f"{KEY_SCHEME}_{prefix}_{secret}")


def parse_key(value: str) -> ApiKey:
    """Parse ``ag_<prefix>_<secret>`` strictly; raise InvalidKeyError otherwise."""
    if len(value) != KEY_LENGTH:
        raise InvalidKeyError
    match = _KEY_PATTERN.fullmatch(value)
    if match is None:
        raise InvalidKeyError
    return ApiKey(prefix=match.group(1), secret=match.group(2))


def is_valid_prefix(value: str) -> bool:
    return PREFIX_PATTERN.fullmatch(value) is not None


def hash_key(key: ApiKey) -> str:
    """sha256 of the full key, lowercase hex (what ``api_credentials.key_hash`` stores)."""
    return hashlib.sha256(key.value.encode("ascii")).hexdigest()


def key_matches(key: ApiKey, stored_hash: str | None) -> bool:
    """Constant-time check of ``key`` against ``stored_hash``.

    ``stored_hash`` is None when no credential has the key's prefix. The key is hashed
    and compared in that case too, so unknown prefixes take no shortcut.
    """
    expected = _UNKNOWN_PREFIX_HASH if stored_hash is None else stored_hash
    matched = hmac.compare_digest(hash_key(key).encode("ascii"), expected.encode("ascii"))
    return matched and stored_hash is not None
