"""U4 (TASK-021, gate C8, audit §6.1): the stress test's evidence writer, without a database.

When AGENTGUARD_EVIDENCE_DIR is set, `tests/integration/test_revocation_stress.py` writes
`stress.json` there with the seed, the iterations (requested and completed), the
operations per kind, the outcome counts, every SQLSTATE seen with its count, the final
request states, the duration and whether the run passed. Unset or empty: nothing is
written. The JSON is deterministic (sorted keys) and holds counts and codes only.

The writer is injected here: these tests never touch the filesystem.
"""

import dataclasses
import json
from collections import Counter
from pathlib import Path
from typing import Any

import pytest

from tests.stress_evidence import (
    EVIDENCE_DIR_VARIABLE,
    EVIDENCE_FILE_NAME,
    StressEvidence,
    evidence_path,
    render,
    write_stress_evidence,
)


def _evidence(**overrides: Any) -> StressEvidence:
    base = StressEvidence(
        seed=1234567,
        iterations=200,
        completed_iterations=200,
        operations=Counter({"t4": 400, "approve": 150, "reconcile": 120}),
        outcomes=Counter({"t4.completed": 398, "t4.lock_timeout": 2}),
        sqlstates=Counter({"55P03": 2}),
        final_states=Counter({"SUCCEEDED": 300, "EXPIRED": 120}),
        duration_seconds=41.23456,
        passed=True,
    )
    return dataclasses.replace(base, **overrides)


class FakeWriter:
    def __init__(self) -> None:
        self.calls: list[tuple[Path, str]] = []

    def __call__(self, path: Path, text: str) -> None:
        self.calls.append((path, text))


def test_the_variable_and_the_file_name() -> None:
    assert EVIDENCE_DIR_VARIABLE == "AGENTGUARD_EVIDENCE_DIR"
    assert EVIDENCE_FILE_NAME == "stress.json"


@pytest.mark.parametrize("environ", [{}, {"AGENTGUARD_EVIDENCE_DIR": ""}])
def test_nothing_is_written_without_the_variable(environ: dict[str, str]) -> None:
    writer = FakeWriter()
    assert evidence_path(environ) is None
    assert write_stress_evidence(_evidence(), environ, writer=writer) is None
    assert writer.calls == []


def test_it_writes_stress_json_in_the_directory() -> None:
    writer = FakeWriter()
    environ = {"AGENTGUARD_EVIDENCE_DIR": "/evidence"}
    path = write_stress_evidence(_evidence(), environ, writer=writer)
    assert path == Path("/evidence/stress.json")
    assert writer.calls == [(Path("/evidence/stress.json"), render(_evidence()))]


def test_the_document() -> None:
    document = json.loads(render(_evidence()))
    assert document == {
        "seed": 1234567,
        "iterations": 200,
        "completed_iterations": 200,
        "operations": {"approve": 150, "reconcile": 120, "t4": 400},
        "outcomes": {"t4.completed": 398, "t4.lock_timeout": 2},
        "sqlstates": {"55P03": 2},
        "final_states": {"EXPIRED": 120, "SUCCEEDED": 300},
        "duration_seconds": 41.235,
        "passed": True,
    }


def test_the_rendering_is_deterministic_and_ends_with_a_newline() -> None:
    text = render(_evidence())
    assert text.endswith("\n")
    reordered = _evidence(
        operations=Counter({"reconcile": 120, "approve": 150, "t4": 400}),
        final_states=Counter({"EXPIRED": 120, "SUCCEEDED": 300}),
    )
    assert render(reordered) == text
    assert list(json.loads(text)) == sorted(json.loads(text))


def test_a_failed_run_is_recorded_as_such() -> None:
    document = json.loads(render(_evidence(completed_iterations=17, passed=False)))
    assert (document["completed_iterations"], document["passed"]) == (17, False)


def test_empty_counts_are_empty_objects() -> None:
    document = json.loads(render(_evidence(sqlstates=Counter(), outcomes=Counter())))
    assert document["sqlstates"] == {} and document["outcomes"] == {}


@pytest.mark.parametrize("bad", ["../x", "ab", "5503", "55p03", "55P03;"])
def test_only_sqlstate_codes_are_accepted(bad: str) -> None:
    with pytest.raises(ValueError, match="SQLSTATE"):
        render(_evidence(sqlstates=Counter({bad: 1})))
