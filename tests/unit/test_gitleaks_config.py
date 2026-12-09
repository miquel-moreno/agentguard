"""U2 (TASK-021, gate C8): the secret scan's allowlist is exactly the development values.

`.gitleaks.toml` (used by the CI `secret-scan` job and the owner's host scan) extends
gitleaks' default rules and allowlists **only**:

- each value of `agentguard.config.KNOWN_DEVELOPMENT_SECRETS`, as a regex anchored on
  that exact string (`^<escaped value>$`);
- the `dev-only-` marker (`agentguard.config.DEVELOPMENT_SECRET_PREFIX`), anchored at the
  start, followed by the characters a database password may use.

Nothing broader: no path, commit or stopword allowlist, one allowlist, secret target.
Adding a development value to the config list without the allowlist (or the reverse)
fails here.
"""

import functools
import re
import tomllib
from pathlib import Path
from typing import Any

from agentguard import config

CONFIG = Path(__file__).resolve().parents[2] / ".gitleaks.toml"

# The characters scripts/gen-demo-secrets and bootstrap-logins allow ([A-Za-z0-9._~-]).
PREFIX_TAIL = r"[A-Za-z0-9._~-]+"


@functools.cache
def _document() -> dict[str, Any]:
    """Read when a test runs, never at import (the tests image does not carry it)."""
    return tomllib.loads(CONFIG.read_text(encoding="utf-8"))


def expected_regexes() -> set[str]:
    exact = {f"^{re.escape(value)}$" for value in config.KNOWN_DEVELOPMENT_SECRETS}
    prefix = f"^{re.escape(config.DEVELOPMENT_SECRET_PREFIX)}{PREFIX_TAIL}$"
    return {*exact, prefix}


def _allowlists() -> list[dict[str, Any]]:
    allowlists = _document().get("allowlists")
    assert isinstance(allowlists, list)
    return allowlists


def test_it_extends_the_default_rules() -> None:
    assert _document()["extend"] == {"useDefault": True}
    assert "rules" not in _document()  # no rule of our own, none disabled


def test_there_is_exactly_one_global_allowlist_and_no_legacy_one() -> None:
    assert len(_allowlists()) == 1
    assert "allowlist" not in _document()


def test_the_allowlist_is_exactly_the_development_values() -> None:
    [allowlist] = _allowlists()
    assert set(allowlist["regexes"]) == expected_regexes()
    assert len(allowlist["regexes"]) == len(expected_regexes())  # no duplicate


def test_the_allowlist_has_no_broader_member() -> None:
    [allowlist] = _allowlists()
    assert set(allowlist) == {"description", "regexTarget", "regexes"}
    assert allowlist["regexTarget"] == "secret"


def test_every_regex_is_anchored_and_matches_only_its_value() -> None:
    [allowlist] = _allowlists()
    for pattern in allowlist["regexes"]:
        assert pattern.startswith("^") and pattern.endswith("$"), pattern
    compiled = [re.compile(p) for p in allowlist["regexes"]]
    for value in config.KNOWN_DEVELOPMENT_SECRETS:
        assert any(c.fullmatch(value) for c in compiled), value
    # Near misses are not allowlisted: a real secret that merely contains a value.
    for near in (
        "x" + "not-a-real-password",
        "not-a-real-password" + "x",
        "prefix-dev-only-value",
        "dev-only-",  # the marker alone
        "Dev-only-abc",
        "a-real-generated-secret-0123456789abcdef",
    ):
        assert not any(c.fullmatch(near) for c in compiled), near
