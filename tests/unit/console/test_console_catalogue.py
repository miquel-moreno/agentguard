"""Both languages say the same things, and `Accept-Language` picks one (TASK-039; ADR-004 §11)."""

import dataclasses
import json
import re
from collections.abc import Iterator
from pathlib import Path

import pytest

from agentguard.console.catalogue import CATALOGUE, Strings, path_language
from agentguard.console.credentials import ChangeRefusal
from agentguard.console.language import choose_language
from agentguard.console.passwords import Refusal
from tests.unit.console.support import call, console

ROOT = Path(__file__).resolve().parents[3]
ERROR_STATUSES = {400, 403, 404, 405, 413, 415, 500, 503}
# No approved copy exists for these: written in TASK-039 and TASK-042.
NOT_IN_THE_APPROVED_COPY = {
    "skip_to_content",
    "go_to_sign_in",
    "reference",
    "brand",
    "home",
    "go_home",
    "greeting",
    "session_ends",
    "reviewer_role",  # the approved one names a gender the console does not know
    "stay_signed_in",  # the words of ADR-004 §8
    "session_ended",  # AMENDMENTS.md §11: its own test below
    "password_title",
    "password_lead_temporary",
    "password_lead",
    "current_password",
    "new_password",
    "confirm_password",
    "save_password",
}
# The canvas shows one person's name; the console shows whoever is signed in.
APPROVED_WITH_A_NAME = {"account_and_preferences": "Alicia Torres"}


def _flat(strings: Strings) -> Iterator[tuple[str, str]]:
    for field in dataclasses.fields(strings):
        value = getattr(strings, field.name)
        if field.name == "errors":
            for status, text in value.items():
                yield f"errors.{status}.title", text.title
                yield f"errors.{status}.message", text.message
        elif field.name == "password_refusals":
            for code, text in value.items():
                yield f"password_refusals.{code}", text
        elif field.name == "password_rules":
            for number, text in enumerate(value):
                yield f"password_rules.{number}", text
        else:
            yield field.name, value


def _placeholders(text: str) -> list[str]:
    return sorted(re.findall(r"\{[^}]*\}", text))


def test_the_catalogues_have_the_same_keys_and_placeholders() -> None:
    assert set(CATALOGUE) == {"es", "en"}
    spanish, english = dict(_flat(CATALOGUE["es"])), dict(_flat(CATALOGUE["en"]))
    assert spanish.keys() == english.keys()
    for key, text in spanish.items():
        assert _placeholders(text) == _placeholders(english[key]), key


@pytest.mark.parametrize("language", ["es", "en"])
def test_the_catalogue_strings(language: str) -> None:
    strings = CATALOGUE[language]
    assert set(strings.errors) == ERROR_STATUSES
    for key, text in _flat(strings):
        assert text == text.strip() != "", key
        assert not re.search(r"[<>&]", text), key  # no HTML, no entity
        if language == "es":
            assert not re.search(r"\busted(es)?\b", text, re.IGNORECASE), key  # `tú`


def test_the_languages_really_differ() -> None:
    spanish, english = dict(_flat(CATALOGUE["es"])), dict(_flat(CATALOGUE["en"]))
    assert {key for key, text in spanish.items() if english[key] == text} == {"brand"}


def test_the_approved_strings_are_used_as_approved() -> None:
    approved = set()
    for name in ("signin.json", "states.json"):
        document = json.loads((ROOT / "docs/design/v0.2/copy" / name).read_text("utf-8"))
        approved |= {(item["es"], item["en"]) for item in document}
    spanish, english = dict(_flat(CATALOGUE["es"])), dict(_flat(CATALOGUE["en"]))
    for key, text in spanish.items():
        if "." not in key and key not in NOT_IN_THE_APPROVED_COPY:
            name = APPROVED_WITH_A_NAME.get(key, "")
            pair = (text.replace("{name}", name), english[key].replace("{name}", name))
            assert pair in approved, key


def test_the_session_ended_copy_is_the_amendments() -> None:
    document = (ROOT / "docs/design/v0.2/AMENDMENTS.md").read_text("utf-8")
    section = " ".join(document.split("### 11. Session ended", 1)[1].split("\n## ", 1)[0].split())
    for language in ("es", "en"):
        assert f'"{CATALOGUE[language].session_ended}"' in section


@pytest.mark.parametrize("language", ["es", "en"])
def test_every_password_refusal_has_one_sentence(language: str) -> None:
    sentences = CATALOGUE[language].password_refusals
    shown = {*Refusal, *ChangeRefusal} - {ChangeRefusal.SESSION_ENDED}  # a redirect instead
    assert set(sentences) == {str(code) for code in shown}
    assert len(set(sentences.values())) == len(sentences)
    rules = " ".join(CATALOGUE[language].password_rules)
    assert "{minimum}" in rules and "{maximum}" in rules


# --- Accept-Language ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("header", "expected"),
    [
        (None, "es"),
        ("", "es"),
        ("*", "es"),
        ("fr, de;q=0.9", "es"),
        ("en", "en"),
        ("es", "es"),
        ("EN-gb", "en"),
        ("es-419,es;q=0.9,en;q=0.8", "es"),
        ("en-US,en;q=0.9,es;q=0.8", "en"),
        ("es;q=0.5, en;q=0.7", "en"),
        ("en;q=0.5, es;q=0.7", "es"),
        ("fr, en;q=0.1", "en"),
        ("en, es", "en"),  # a tie: the first one
        ("es, en", "es"),
        ("en;q=0", "es"),
        ("en;q=0, es;q=0", "es"),
        ("en;q=2", "es"),  # not a q-value
        ("en;q=abc", "es"),
        ("en;q=-1", "es"),
        ("english", "es"),
        ("en ; q=0.4 , es;q=0.3", "en"),
        (",".join(["fr"] * 500) + ",en", "es"),  # bounded work
    ],
)
def test_the_language_of_the_first_redirect(header: str | None, expected: str) -> None:
    headers = [] if header is None else [("accept-language", header)]
    answer = call(console(), "GET", "/", headers)
    assert (answer.status, answer.one("location")) == (302, f"/{expected}/sign-in")


def test_repeated_headers_are_one_list() -> None:
    assert choose_language(["fr", "en;q=0.5, es;q=0.6"]) == "es"
    assert choose_language(["en;q=0.9", "es;q=0.8"]) == "en"


def test_accept_language_never_changes_a_page_with_a_language() -> None:
    answer = call(console(), "GET", "/es/sign-in", [("accept-language", "en")])
    assert '<html lang="es">' in answer.text


@pytest.mark.parametrize(
    ("path", "expected"),
    [
        ("/en", "en"),
        ("/en/x/y", "en"),
        ("/es/x", "es"),
        ("/", "es"),
        ("/english", "es"),
        ("", "es"),
    ],
)
def test_the_language_of_an_error_page(path: str, expected: str) -> None:
    assert path_language(path) == expected
