"""Evidence of a stress run (TASK-021, gate C8; external audit §6.1).

`tests/integration/test_revocation_stress.py` builds a `StressEvidence` at the end of
its run (also when it fails) and calls `write_stress_evidence`: if AGENTGUARD_EVIDENCE_DIR
is set and not empty, `stress.json` is written there; otherwise nothing happens. The CI
integration job sets it and uploads the file (docs/CI.md).

The document holds the seed (to replay the operation mix with AGENTGUARD_STRESS_SEED),
the iterations requested and completed, the operations per kind, the outcome per
operation kind (`<kind>.completed`, `<kind>.lock_timeout`, `<kind>.deadlock`), every
SQLSTATE seen with its count, the final request states over all iterations, the
duration in seconds and whether the run passed. Counts and codes only: no identifier,
argument, key or message. Unit-tested without a database (tests/unit/test_stress_evidence.py).
"""

import json
import os
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Final

EVIDENCE_DIR_VARIABLE: Final = "AGENTGUARD_EVIDENCE_DIR"
EVIDENCE_FILE_NAME: Final = "stress.json"

_SQLSTATE = re.compile(r"[0-9A-Z]{5}")

Writer = Callable[[Path, str], None]


@dataclass(frozen=True)
class StressEvidence:
    seed: int
    iterations: int
    completed_iterations: int
    operations: Mapping[str, int]
    outcomes: Mapping[str, int]
    sqlstates: Mapping[str, int]
    final_states: Mapping[str, int]
    duration_seconds: float
    passed: bool


def _counts(values: Mapping[str, int]) -> dict[str, int]:
    return {key: int(values[key]) for key in sorted(values)}


def render(evidence: StressEvidence) -> str:
    """The JSON document (sorted keys, two-space indent, trailing newline).

    ValueError if a SQLSTATE key is not a five-character code (nothing else may slip in)."""
    for code in evidence.sqlstates:
        if _SQLSTATE.fullmatch(code) is None:
            raise ValueError("not a SQLSTATE code")
    document = {
        "seed": evidence.seed,
        "iterations": evidence.iterations,
        "completed_iterations": evidence.completed_iterations,
        "operations": _counts(evidence.operations),
        "outcomes": _counts(evidence.outcomes),
        "sqlstates": _counts(evidence.sqlstates),
        "final_states": _counts(evidence.final_states),
        "duration_seconds": round(evidence.duration_seconds, 3),
        "passed": evidence.passed,
    }
    return json.dumps(document, sort_keys=True, indent=2) + "\n"


def evidence_path(environ: Mapping[str, str]) -> Path | None:
    """`<AGENTGUARD_EVIDENCE_DIR>/stress.json`, or None when the variable is unset/empty."""
    directory = environ.get(EVIDENCE_DIR_VARIABLE, "")
    return Path(directory) / EVIDENCE_FILE_NAME if directory else None


def _write_file(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def write_stress_evidence(
    evidence: StressEvidence,
    environ: Mapping[str, str] = os.environ,
    *,
    writer: Writer = _write_file,
) -> Path | None:
    """Write `stress.json` when AGENTGUARD_EVIDENCE_DIR is set; return its path or None."""
    path = evidence_path(environ)
    if path is None:
        return None
    writer(path, render(evidence))
    return path
