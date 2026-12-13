"""`Accept-Language` → `es` or `en`, for `GET /` only (ADR-004 §11).

The language with the highest q-value wins, the first one named on a tie. `q=0` means "not
acceptable". Anything else (no header, no Spanish or English range, `*`, an unreadable
range) falls back to Spanish (Product Owner decision 8).
"""

import re
from collections.abc import Sequence
from typing import Final

from agentguard.console.catalogue import FALLBACK_LANGUAGE
from agentguard.console.routes_matrix import LANGUAGES

_RANGE: Final = re.compile(
    r"(?P<tag>[A-Za-z]{1,8})(?:-[A-Za-z0-9]{1,8})*"
    r"(?:[ \t]*;[ \t]*[qQ]=(?P<q>0(?:\.[0-9]{0,3})?|1(?:\.0{0,3})?))?",
    flags=re.ASCII,
)
_MAX_RANGES: Final = 20


def choose_language(header_values: Sequence[str]) -> str:
    best, best_quality = FALLBACK_LANGUAGE, 0.0
    for item in ",".join(header_values).split(",", _MAX_RANGES)[:_MAX_RANGES]:
        match = _RANGE.fullmatch(item.strip(" \t"))
        if match is None or match["tag"].lower() not in LANGUAGES:
            continue
        quality = 1.0 if match["q"] is None else float(match["q"])
        if quality > best_quality:
            best, best_quality = match["tag"].lower(), quality
    return best
