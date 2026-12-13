"""Passwords of the console's accounts (ADR-004 §6; Amendment 1, DR-07).

**Hash.** Argon2id with the parameters below, RFC 9106's second recommended option. They are
constants of ours, not the library's defaults, and `needs_rehash` compares with them.

**A new password**, in this order (`check_new_password`):

1. Unicode NFC (`normalize`), and no other transformation: nothing is trimmed, folded or
   cut. The same typed characters give the same password on every keyboard and system;
2. 15 to 128 characters (code points) after NFC;
3. at most 512 bytes of UTF-8, before any hashing. 128 characters never need more, so with
   today's limits rule 2 always answers first: this one keeps the bound on the hasher's
   input if that limit ever changes, and it is what bounds a password typed at sign-in;
4. not a single repeated character, not a common one, and without the login name, all
   ignoring case.

The list of common passwords is `data/common_passwords.txt`, whose header states its source.
There is no outbound lookup. This is **not** a claim of NIST SP 800-63B compliance.

**Sign-in** (`Passwords.verify`). An unknown account, an unusable stored hash and an
over-long password are verified against a dummy hash with the same parameters, so each call
does the work of exactly one verification, whatever the reason it fails.

**Concurrency.** `new_password_gate` bounds the hashes of one process: 2 at once, 8 waiting,
5 s at most (`agentguard.console.work_gate`). 64 MiB each, so 128 MiB at most.

Nothing here logs, and no exception text holds a password.
"""

import secrets
import unicodedata
from enum import StrEnum
from pathlib import Path
from typing import Final, Protocol

import argon2
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from agentguard.console.work_gate import WorkGate

TIME_COST: Final = 3
MEMORY_COST_KIB: Final = 65536
PARALLELISM: Final = 4
SALT_BYTES: Final = 16
HASH_BYTES: Final = 32

MIN_CHARACTERS: Final = 15
MAX_CHARACTERS: Final = 128
MAX_BYTES: Final = 512

TEMPORARY_PASSWORD_BYTES: Final = 18  # token_urlsafe: 24 characters, 144 random bits

MAX_RUNNING_HASHES: Final = 2
MAX_QUEUED_HASHES: Final = 8
MAX_WAIT_SECONDS: Final = 5.0

COMMON_PASSWORDS_FILE: Final = Path(__file__).resolve().parent / "data" / "common_passwords.txt"


class Refusal(StrEnum):
    """Why a new password is refused. Fixed codes: `catalogue` has a sentence for each."""

    NOT_TEXT = "NOT_TEXT"  # an unpaired surrogate: no UTF-8 form
    TOO_SHORT = "TOO_SHORT"
    TOO_LONG = "TOO_LONG"
    TOO_MANY_BYTES = "TOO_MANY_BYTES"
    REPEATED_CHARACTER = "REPEATED_CHARACTER"
    COMMON = "COMMON"
    CONTAINS_LOGIN_NAME = "CONTAINS_LOGIN_NAME"


class UnusablePasswordError(ValueError):
    """`Passwords.hash` got a password outside the length rules. Fixed text."""

    def __init__(self) -> None:
        super().__init__("the password is outside the length rules")


def _common_passwords() -> frozenset[str]:
    lines = COMMON_PASSWORDS_FILE.read_text(encoding="utf-8").splitlines()
    return frozenset(line for line in lines if line and not line.startswith("#"))


COMMON_PASSWORDS: Final = _common_passwords()


def normalize(password: str) -> str:
    return unicodedata.normalize("NFC", password)


def _utf8(normalized: str) -> bytes | None:
    """The bytes the hasher gets, or None if there are none or too many."""
    try:
        encoded = normalized.encode("utf-8")
    except UnicodeEncodeError:
        return None
    return encoded if len(encoded) <= MAX_BYTES else None


def _length_refusal(normalized: str) -> Refusal | None:
    if len(normalized) < MIN_CHARACTERS:
        return Refusal.TOO_SHORT
    if len(normalized) > MAX_CHARACTERS:
        return Refusal.TOO_LONG
    try:
        size = len(normalized.encode("utf-8"))
    except UnicodeEncodeError:
        return Refusal.NOT_TEXT
    return Refusal.TOO_MANY_BYTES if size > MAX_BYTES else None


def has_password_form(password: str) -> bool:
    """Could this be anybody's password? The length rules only: every stored password passed
    them, so a sign-in that fails them is refused without looking at any account."""
    return _length_refusal(normalize(password)) is None


def check_new_password(password: str, login_name: str) -> Refusal | None:
    """None if `password` may become the password of `login_name`."""
    normalized = normalize(password)
    refusal = _length_refusal(normalized)
    if refusal is not None:
        return refusal
    folded = normalized.casefold()
    if len(set(folded)) == 1:
        return Refusal.REPEATED_CHARACTER
    if folded in COMMON_PASSWORDS:
        return Refusal.COMMON
    if login_name.casefold() in folded:
        return Refusal.CONTAINS_LOGIN_NAME
    return None


def new_temporary_password() -> str:
    """A generated one-time password. It passes the length rule; it is for one sign-in,
    which leads only to choosing another."""
    return secrets.token_urlsafe(TEMPORARY_PASSWORD_BYTES)


class Hasher(Protocol):
    """The part of `argon2.PasswordHasher` used here (replaced by a fake in the tests)."""

    def hash(self, password: bytes) -> str: ...

    def verify(self, hash: str, password: bytes) -> bool: ...


_ARGON2: Final = argon2.PasswordHasher(
    time_cost=TIME_COST,
    memory_cost=MEMORY_COST_KIB,
    parallelism=PARALLELISM,
    hash_len=HASH_BYTES,
    salt_len=SALT_BYTES,
    type=argon2.Type.ID,
)


def needs_rehash(stored_hash: str) -> bool:
    """True if `stored_hash` was not made with exactly the constants of this module."""
    return _ARGON2.check_needs_rehash(stored_hash)


# The hash of a random value that nobody keeps, made once, when the module is imported.
_DUMMY_HASH: Final = _ARGON2.hash(secrets.token_bytes(SALT_BYTES))
_FILLER: Final = b"an over-long or unencodable password is never hashed"


class Passwords:
    """Hashing and verification. Blocking: the console calls it through its gate."""

    def __init__(self, hasher: Hasher = _ARGON2, dummy_hash: str = _DUMMY_HASH) -> None:
        self._hasher = hasher
        self._dummy_hash = dummy_hash

    def hash(self, password: str) -> str:
        """The PHC string to store. Refuses, and never cuts, a password outside the length
        rules; the denylist is `check_new_password`'s, which the caller runs first."""
        normalized = normalize(password)
        encoded = _utf8(normalized)
        if encoded is None or _length_refusal(normalized) is not None:
            raise UnusablePasswordError
        return self._hasher.hash(encoded)

    def verify(self, stored_hash: str | None, password: str) -> bool:
        """Does `password` match? `stored_hash` is None for an unknown account."""
        encoded = _utf8(normalize(password))
        if stored_hash is None or encoded is None:
            self._work(_FILLER if encoded is None else encoded)
            return False
        try:
            return self._hasher.verify(stored_hash, encoded)
        except VerifyMismatchError:
            return False
        except InvalidHashError:  # refused before any hashing
            self._work(encoded)
            return False

    def _work(self, encoded: bytes) -> None:
        """One verification whose result means nothing."""
        try:
            self._hasher.verify(self._dummy_hash, encoded)
        except VerifyMismatchError:
            return


def new_password_gate() -> WorkGate:
    """The bound on this process's hashes; the console makes one at start."""
    return WorkGate(
        running=MAX_RUNNING_HASHES, queued=MAX_QUEUED_HASHES, wait_seconds=MAX_WAIT_SECONDS
    )
