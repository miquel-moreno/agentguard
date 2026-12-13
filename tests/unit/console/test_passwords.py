"""The password rules and the hashing (TASK-041; ADR-004 §6, Amendment 1 DR-07)."""

import re
import unicodedata

import argon2
import pytest
from argon2.exceptions import InvalidHashError, VerifyMismatchError

from agentguard.console import passwords
from agentguard.console.passwords import Passwords, Refusal, UnusablePasswordError
from tests.support import capture_all_logs

LOGIN = "alice.console"
DECOMPOSED = "é"  # e + a combining accent: two characters, one after NFC
COMPOSED = "é"
EMOJI = "\U0001f600"  # one character, four bytes of UTF-8


def _varied(length: int) -> str:
    """`length` characters that no other rule refuses."""
    return ("kestrel7-marble-" * 20)[:length]


class FakeHasher:
    """Counts the work. A hash is the password's bytes with a mark in front."""

    def __init__(self) -> None:
        self.calls: list[tuple[str, bytes]] = []

    def hash(self, password: bytes) -> str:
        self.calls.append(("hash", password))
        return "fake:" + password.hex()

    def verify(self, hash: str, password: bytes) -> bool:
        if not hash.startswith("fake:"):
            raise InvalidHashError
        self.calls.append(("verify", password))
        if hash != "fake:" + password.hex():
            raise VerifyMismatchError
        return True


@pytest.fixture
def hasher() -> FakeHasher:
    return FakeHasher()


@pytest.fixture
def service(hasher: FakeHasher) -> Passwords:
    return Passwords(hasher, dummy_hash="fake:dummy")


# --- the parameters -----------------------------------------------------------------------


def test_the_parameters_are_our_constants() -> None:
    constants = (
        passwords.TIME_COST,
        passwords.MEMORY_COST_KIB,
        passwords.PARALLELISM,
        passwords.SALT_BYTES,
        passwords.HASH_BYTES,
    )
    assert constants == (3, 65536, 4, 16, 32)
    hashed = Passwords().hash(_varied(20))
    assert hashed.startswith("$argon2id$v=19$m=65536,t=3,p=4$")
    found = argon2.extract_parameters(hashed)
    assert (found.salt_len, found.hash_len, found.type) == (16, 32, argon2.Type.ID)
    assert passwords.needs_rehash(hashed) is False
    assert argon2.extract_parameters(passwords._DUMMY_HASH) == found  # the same work


@pytest.mark.parametrize(
    "changes",
    [
        {"time_cost": 2},
        {"memory_cost": 8192},
        {"parallelism": 1},
        {"salt_len": 8},
        {"hash_len": 16},
        {"type": argon2.Type.I},
    ],
    ids=lambda changes: next(iter(changes)),
)
def test_a_hash_with_any_other_parameter_needs_a_rehash(changes: dict[str, object]) -> None:
    ours: dict[str, object] = {
        "time_cost": passwords.TIME_COST,
        "memory_cost": passwords.MEMORY_COST_KIB,
        "parallelism": passwords.PARALLELISM,
        "hash_len": passwords.HASH_BYTES,
        "salt_len": passwords.SALT_BYTES,
    }
    other = argon2.PasswordHasher(**(ours | changes))  # type: ignore[arg-type]
    assert passwords.needs_rehash(other.hash(_varied(20))) is True


def test_a_real_round_trip() -> None:
    service = Passwords()
    hashed = service.hash("una frase larga " + DECOMPOSED)
    assert service.verify(hashed, "una frase larga " + COMPOSED) is True  # NFC both times
    assert service.verify(hashed, "una frase larga e") is False
    assert service.verify(None, "una frase larga e") is False
    assert service.hash(_varied(20)) != service.hash(_varied(20))  # a new salt each time


# --- one table of length and bytes --------------------------------------------------------

LENGTHS: list[tuple[str, str, Refusal | None]] = [
    ("empty", "", Refusal.TOO_SHORT),
    ("14 characters", _varied(14), Refusal.TOO_SHORT),
    ("15 characters", _varied(15), None),
    ("128 characters", _varied(128), None),
    ("129 characters", _varied(129), Refusal.TOO_LONG),
    ("15 typed, 14 after NFC", _varied(13) + DECOMPOSED, Refusal.TOO_SHORT),
    ("16 typed, 15 after NFC", _varied(14) + DECOMPOSED, None),
    ("129 typed, 128 after NFC", _varied(127) + DECOMPOSED, None),
    ("130 typed, 129 after NFC", _varied(128) + DECOMPOSED, Refusal.TOO_LONG),
    # Characters, not bytes: 14 of them are too few, whatever their size.
    ("14 characters, 56 bytes", EMOJI * 13 + "\U0001f680", Refusal.TOO_SHORT),
    ("15 characters, 60 bytes", EMOJI * 14 + "\U0001f680", None),
    # The largest password there is: 128 characters of 4 bytes are exactly 512 bytes.
    ("128 characters, 512 bytes", EMOJI * 127 + "\U0001f680", None),
    ("129 characters, 516 bytes", EMOJI * 128 + "\U0001f680", Refusal.TOO_LONG),
    # Spaces count and stay: nothing is trimmed.
    ("a space at each end makes 15", f" {_varied(13)} ", None),
    ("a lone surrogate", _varied(20) + "\ud800", Refusal.NOT_TEXT),
]


@pytest.mark.parametrize(
    ("typed", "expected"), [(t, e) for _, t, e in LENGTHS], ids=[n for n, _, _ in LENGTHS]
)
def test_length_and_bytes(
    typed: str, expected: Refusal | None, service: Passwords, hasher: FakeHasher
) -> None:
    assert passwords.check_new_password(typed, LOGIN) is expected
    if expected is not None:
        with pytest.raises(UnusablePasswordError) as raised:
            service.hash(typed)
        assert str(raised.value) == "the password is outside the length rules"
        assert hasher.calls == []  # refused before any hashing
        return
    service.hash(typed)
    # Nothing but NFC: every character reaches the hasher.
    [(_, sent)] = hasher.calls
    assert sent == unicodedata.normalize("NFC", typed).encode("utf-8")
    assert len(sent) <= passwords.MAX_BYTES


def test_the_byte_limit_holds_on_its_own(monkeypatch: pytest.MonkeyPatch) -> None:
    """128 characters never pass 512 bytes, so the character rule answers first today. With
    a larger character limit the byte limit still stops the password."""
    typed = EMOJI * 128 + "ab"  # 130 characters, 514 bytes
    assert passwords.check_new_password(typed, LOGIN) is Refusal.TOO_LONG
    monkeypatch.setattr(passwords, "MAX_CHARACTERS", 1000)
    assert passwords.check_new_password(typed, LOGIN) is Refusal.TOO_MANY_BYTES
    assert passwords.check_new_password(EMOJI * 127 + "abcd", LOGIN) is None  # 512 exactly
    with pytest.raises(UnusablePasswordError):
        Passwords(FakeHasher()).hash(typed)


# --- the denylist -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("typed", "expected"),
    [
        ("passwordpassword", Refusal.COMMON),
        ("PasswordPASSWORD", Refusal.COMMON),
        ("qwertyuiopasdfghjkl", Refusal.COMMON),
        ("CONTRASEÑASEGURA", Refusal.COMMON),
        ("contraseñasegura", Refusal.COMMON),  # decomposed ñ
        ("a" * 15, Refusal.REPEATED_CHARACTER),
        ("aA" * 10, Refusal.REPEATED_CHARACTER),
        (" " * 20, Refusal.REPEATED_CHARACTER),
        (EMOJI * 15, Refusal.REPEATED_CHARACTER),
        ("xx-alice.console-xx", Refusal.CONTAINS_LOGIN_NAME),
        ("ALICE.CONSOLE-2026", Refusal.CONTAINS_LOGIN_NAME),
        # The whole password is compared, so a longer phrase is the person's choice.
        ("passwordpassword and eleven herons", None),
        (" passwordpassword", None),  # not trimmed, and so not on the list
        ("aaaaaaaaaaaaaab", None),
        ("alice likes long consoles", None),
    ],
)
def test_the_denylist(typed: str, expected: Refusal | None) -> None:
    assert passwords.check_new_password(typed, LOGIN) is expected


def test_a_password_equal_to_the_login_name_is_refused() -> None:
    login = "alice.console-operator"
    assert passwords.check_new_password(login, login) is Refusal.CONTAINS_LOGIN_NAME


def test_the_list_is_the_documented_file() -> None:
    text = passwords.COMMON_PASSWORDS_FILE.read_text(encoding="utf-8")
    entries = [line for line in text.splitlines() if line and not line.startswith("#")]
    assert len(entries) == len(set(entries)) == len(passwords.COMMON_PASSWORDS) == 365
    for entry in entries:
        # An entry in any other form could never match.
        assert unicodedata.normalize("NFC", entry).casefold() == entry
        assert passwords.MIN_CHARACTERS <= len(entry) <= passwords.MAX_CHARACTERS
    header = text.split("\n\n", 1)[0]
    assert "written by hand for this project" in header
    assert "not a claim of NIST" in header


# --- sign-in: equal work ------------------------------------------------------------------


def test_every_verification_is_exactly_one_call_of_the_hasher(
    service: Passwords, hasher: FakeHasher
) -> None:
    stored = service.hash(_varied(20))
    attempts = {
        "right": (stored, _varied(20), True),
        "wrong": (stored, _varied(21), False),
        "an unknown account": (None, _varied(20), False),
        "a stored value that is no hash": ("not-a-hash", _varied(20), False),
        "shorter than a new one may be": (stored, "x", False),
        "over 512 bytes": (stored, "x" * 513, False),
        "over 512 bytes, unknown account": (None, "x" * 100_000, False),
        "a lone surrogate": (stored, "\ud800", False),
    }
    for name, (stored_hash, typed, expected) in attempts.items():
        hasher.calls.clear()
        assert service.verify(stored_hash, typed) is expected, name
        assert [kind for kind, _ in hasher.calls] == ["verify"], name
        assert len(hasher.calls[0][1]) <= passwords.MAX_BYTES, name


def test_the_dummy_hash_is_made_once_and_matches_nothing_known() -> None:
    first, second = Passwords(), Passwords()
    assert first._dummy_hash is second._dummy_hash is passwords._DUMMY_HASH
    assert first.verify(None, "") is False


# --- temporary passwords ------------------------------------------------------------------


def test_temporary_passwords() -> None:
    values = {passwords.new_temporary_password() for _ in range(200)}
    assert len(values) == 200
    for value in values:
        assert re.fullmatch(r"[A-Za-z0-9_-]{24}", value)  # token_urlsafe(18)
        assert passwords._length_refusal(passwords.normalize(value)) is None


# --- nothing is logged --------------------------------------------------------------------


def test_nothing_is_logged_and_no_exception_holds_the_password(service: Passwords) -> None:
    marker = "AGSENTINEL"
    with capture_all_logs() as logs:
        stored = service.hash(marker + _varied(15))
        service.verify(stored, marker)
        service.verify(None, marker * 100)
        passwords.check_new_password(marker, marker.lower())
        with pytest.raises(UnusablePasswordError) as raised:
            service.hash(marker)
    assert logs.containing(marker, stored) == []
    assert marker not in repr(raised.value) and raised.value.__context__ is None
