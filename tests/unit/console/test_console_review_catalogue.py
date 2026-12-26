"""The strings of the overview, the inbox and the decision screen (TASK-043; ADR-004 §8, §11).

The lists of codes come from the enums and from the demo policy, so a new code without a
sentence in both languages fails here. `test_console_catalogue.py` compares the keys and the
placeholders of the two languages for these strings as well.
"""

import json
import re
from pathlib import Path

import pytest

from agentguard.console.catalogue import CATALOGUE
from agentguard.console.catalogue_review import REVIEW
from agentguard.console.states import Situation
from agentguard.domain.actions import ActionState
from agentguard.domain.audit import CATALOGUE as AUDIT_CATALOGUE
from agentguard.domain.audit import KNOWN_REASON_CODES
from agentguard.domain.policy import parse_policy
from agentguard.domain.reconcile import AnomalyKind, SkipReason
from agentguard.domain.review_facts import DecisionRefusal, FactGap
from agentguard.executor.client import UnavailableCode
from agentguard.seed import DEMO_POLICY_DOCUMENT
from tests.unit.console.support import LANGUAGES, flat

ROOT = Path(__file__).resolve().parents[3]
DEMO_POLICY = parse_policy(DEMO_POLICY_DOCUMENT)
REASON_CODES = {
    *KNOWN_REASON_CODES,
    *(
        str(code)
        for enum in (AnomalyKind, SkipReason, UnavailableCode, DecisionRefusal)
        for code in enum
    ),
    *(rule.reason_code for rule in DEMO_POLICY.rules),
}
NO_MONEY = {"es": "No se ha movido dinero|no se ha movido dinero", "en": "[Nn]o money moved"}


def test_the_catalogue_has_these_strings() -> None:
    assert {language: CATALOGUE[language].review for language in LANGUAGES} == REVIEW


@pytest.mark.parametrize("language", LANGUAGES)
def test_every_code_has_a_sentence(language: str) -> None:
    review = REVIEW[language]
    assert set(review.reasons) == REASON_CODES
    assert set(review.gaps) == {gap.value for gap in FactGap}
    assert set(review.states) == {state.value for state in ActionState}
    assert set(review.situations) == {situation.value for situation in Situation}
    assert set(review.rules) == {rule.id for rule in DEMO_POLICY.rules}
    assert set(review.events) == {
        name for name, spec in AUDIT_CATALOGUE.items() if spec.request_scoped
    }


@pytest.mark.parametrize("language", LANGUAGES)
def test_no_two_reasons_have_the_same_sentence(language: str) -> None:
    reasons = REVIEW[language].reasons
    assert len({*reasons.values(), REVIEW[language].other_reason}) == len(reasons) + 1


@pytest.mark.parametrize("language", LANGUAGES)
def test_only_the_matrix_rows_that_say_so_claim_that_no_money_moved(language: str) -> None:
    """Above all not UNKNOWN, and not a reason code: the same code can go with any state."""
    claims = {path for path, text in flat(REVIEW[language]) if re.search(NO_MONEY[language], text)}
    assert claims == {
        f"situations.{name}.message"
        for name in ("elapsed", "expired", "rejected", "revoked", "revoked_after_approval")
    }


# --- the approved wording -----------------------------------------------------------------

# What stands for each placeholder in the approved copy, where it has an example value.
_EXAMPLES = {
    "es": {
        "order_total": {"total": "200,00 €"},
        "rule_band": {"lower": "50", "upper": "200 €"},
        "policy_line": {"tenant": "acme", "version": "3"},
        "automatic_mark": {"limit": "50 €"},
        "window": {"minutes": "15"},
    },
    "en": {
        "order_total": {"total": "€200.00"},
        "rule_band": {"lower": "€50", "upper": "€200"},
        "policy_line": {"tenant": "acme", "version": "3"},
        "automatic_mark": {"limit": "€50"},
        "window": {"minutes": "15"},
    },
}
APPROVED = [
    "main_navigation",
    "inbox",
    "pending",
    "by_expiry",
    "request_status",
    "checked",
    "customer",
    "in_scope",
    "order",
    "order_total",
    "rule_applied",
    "rule_band",
    "policy_line",
    "already_refunded",
    "reserved",
    "this_request",
    "automatic_mark",
    "what_happens",
    "next_steps.0.title",
    "next_steps.0.text",
    "next_steps.1.title",
    "next_steps.1.text",
    "next_steps.2.title",
    "next_steps.2.text",
    "reject",
    "audit_log",
    "technical_details",
    "request",
    "tool",
    "agent",
    "policy_version",
    "fingerprint",
    "approval_deadline",
    "window",
    "your_decision",
    "situations.waiting.chip",
    "situations.elapsed.chip",
    "situations.refunded.chip",
    "situations.not_carried_out.chip",
    "situations.not_carried_out.notes.2",
    "situations.unknown.chip",
    "situations.unknown.message",
    "situations.rejected.chip",
    "situations.revoked.chip",
    # TASK-044.
    "no_shortcuts",
    "go_back",
    "recorded",
    "already_decided",
    "decided_by_other",
]


@pytest.mark.parametrize("path", APPROVED)
def test_the_approved_strings_are_used_as_approved(path: str) -> None:
    pairs = set()
    for name in ("inbox.json", "states.json"):
        document = json.loads((ROOT / "docs/design/v0.2/copy" / name).read_text("utf-8"))
        pairs |= {(item["es"], item["en"]) for item in document}
    spanish, english = (
        dict(flat(REVIEW[language]))[path].format(**_EXAMPLES[language].get(path, {}))
        for language in LANGUAGES
    )
    assert (spanish, english) in pairs


# The wording that docs/design/v0.2/AMENDMENTS.md replaced. `{time}` is its `{HH:MM}`.
AMENDED = ["at_request", "now", "not_available", "window", "situations.elapsed.message"]


@pytest.mark.parametrize("language", LANGUAGES)
def test_the_amended_strings_are_the_amendments(language: str) -> None:
    document = (ROOT / "docs/design/v0.2/AMENDMENTS.md").read_text("utf-8")
    strings = dict(flat(REVIEW[language]))
    for path in AMENDED:
        text = strings[path].replace("{time}", "{HH:MM}").replace("{minutes}", "{N}")
        assert f'"{text}"' in document, path
    # The deadline of today (TASK-044: tomorrow and other days add their words).
    today = strings["today_at"].replace("{time}", "{HH:MM}")
    deadline = f"{strings['expires_at'].format(when=today)} · {strings['minutes_left']}"
    deadline = deadline.replace("{minutes}", "{N}")
    assert f'"{deadline}"' in document


def test_the_unknown_outcome_says_do_not_request_it_again_and_never_withdrawn() -> None:
    """ADR-004 §8 (TASK-044): UNKNOWN is exempt from revocation (AMENDMENTS change 6)."""
    for language, words, never in (
        ("es", ("No la pidas otra vez", "un operador tiene que comprobarla"), r"[Rr]etirad"),
        ("en", ("Do not request it again", "an operator must check it"), r"[Ww]ithdrawn"),
    ):
        advice = REVIEW[language].unknown_advice
        assert all(part in advice for part in words)
        unknown = REVIEW[language].situations[Situation.UNKNOWN.value]
        for text in (advice, unknown.message, *unknown.notes):
            assert re.search(never, text) is None
            assert re.search(NO_MONEY[language], text) is None


@pytest.mark.parametrize("language", LANGUAGES)
def test_approval_is_not_authorization_nor_execution(language: str) -> None:
    """The confirmation page and the notes never say that an approval refunded anything."""
    review = REVIEW[language]
    refunded = {"es": r"[Dd]evuelt|[Rr]eembolsad|[Ee]jecutad", "en": r"[Rr]efunded|[Ee]xecuted"}
    for text in (
        review.approve_consequence,
        review.confirm_approve,
        review.you_approved,
        review.you_had_approved,
        review.other_approved,
        review.recorded,
    ):
        assert re.search(refunded[language], text) is None, text


def test_the_unknown_outcome_says_what_to_do() -> None:
    """ADR-004 §8: neither success nor failure, not retried, no second request."""
    for language, words in (
        ("es", ("No es un éxito ni un fallo", "no se reintenta", "no hay que crear otra")),
        ("en", ("neither success nor failure", "not retried", "no new request")),
    ):
        message = REVIEW[language].situations[Situation.UNKNOWN.value].message
        assert all(part in message for part in words)
