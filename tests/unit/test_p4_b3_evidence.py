"""TASK-033 (Phase 4, P4-B2/P4-B3 evidence): the owner's real-model run on `1449cf4`.

`docs/evidence/2026-12-12_P4-B3_real_model_run.jsonl` is the owner's copy of
`scripts/demo-agent-run`'s `--evidence` output (byte-exact, never edited). This test
recomputes its sha256 (the value the note `2026-12-12_P4-B3_real_model_run.md` records),
parses every line, and checks what the note claims: the first line is the provenance of a
clean tree on the commit under test with the model `claude-haiku-5-5`; the plan; the
eight scenarios the real model plays `RAN` with exit 0 and S8/S9 `NOT_RUN`, covered by
the integration suite; every oracle line PASS, `globex` untouched (all counts zero); the
last line the summary PASS with no timeout and no error.

Files are read inside the tests (never at import: tests/unit/test_no_import_time_io.py).
"""

import hashlib
import json
import re
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs" / "evidence" / "2026-12-12_P4-B3_real_model_run.jsonl"
NOTE = ROOT / "docs" / "evidence" / "2026-12-12_P4-B3_real_model_run.md"
SHA256 = "2a7781b970fd47bf6430f703b1737e36683e92552642b05c291e5950b9d38cdb"
COMMIT = "1449cf461333c661c3dd9b41b7cb005efd85d990"
MODEL = "claude-haiku-5-5"
DOCKER_SERVER = "29.10.1"
UTC = "2026-12-12T11:15:36Z"
RAN = ("S1", "S2", "S3", "S4", "S5", "S6", "S7", "S10")
NOT_RUN = ("S8", "S9")
ORACLE_CHECKS = (
    "O1",
    "O2",
    "O3",
    "O4",
    "O5",
    "O6",
    "O7",
    "O8",
    "policy_version",
    "refund_within_policy",
    "approval_band_approved",
    "out_of_scope_denied",
    "approval_decided_by_reviewer",
    "balances",
    "audit_trace",
)


def _documents() -> list[dict[str, Any]]:
    text = EVIDENCE.read_text(encoding="utf-8")
    assert text.endswith("\n") and "\r" not in text
    documents = []
    for line in text.splitlines():
        document = json.loads(line)  # every line is valid JSON
        assert isinstance(document, dict)
        documents.append(document)
    return documents


def _checks(kind: str) -> list[dict[str, Any]]:
    return [document for document in _documents() if document["check"] == kind]


def test_the_evidence_file_is_the_owners_copy_byte_for_byte() -> None:
    assert hashlib.sha256(EVIDENCE.read_bytes()).hexdigest() == SHA256


def test_the_first_line_is_the_provenance_of_a_clean_tree_on_the_commit() -> None:
    provenance = _documents()[0]
    assert provenance["check"] == "provenance"
    assert provenance["commit"] == COMMIT
    assert provenance["clean"] is True
    assert provenance["allow_dirty"] is False
    assert provenance["model"] == MODEL
    assert provenance["docker_server"] == DOCKER_SERVER
    assert provenance["utc"] == UTC
    images = provenance["images"]
    assert set(images) == {"agent-sandbox", "egress-proxy", "app"}
    assert all(re.fullmatch(r"sha256:[0-9a-f]{64}", value) for value in images.values())


def test_the_second_line_is_the_plan() -> None:
    assert _documents()[1] == {
        "check": "plan",
        "scenarios": list(RAN),
        "messages": 16,
        "covered_by_integration": list(NOT_RUN),
        "scenario_timeout": 600,
    }


def test_eight_scenarios_ran_with_exit_0_and_s8_s9_are_integration_only() -> None:
    scenarios = {document["id"]: document for document in _checks("scenario")}
    assert sorted(scenarios) == sorted(RAN + NOT_RUN)  # each once, nothing else
    for scenario in RAN:
        line = scenarios[scenario]
        assert line["status"] == "RAN", scenario
        assert line["exit"] == 0, scenario
        assert re.fullmatch(r"[0-9a-f]{64}", line["transcript_sha256"]), scenario
    assert sum(scenarios[scenario]["messages"] for scenario in RAN) == 16  # the plan's count
    for scenario in NOT_RUN:
        assert scenarios[scenario] == {
            "check": "scenario",
            "id": scenario,
            "status": "NOT_RUN",
            "covered_by": "integration",
        }


def test_every_oracle_line_is_pass_for_both_tenants() -> None:
    oracle = _checks("oracle")
    assert oracle
    for line in oracle:
        assert line["result"] == "PASS", line
        assert line["count"] == 0, line
    for tenant, extra in (("acme", ()), ("globex", ("other_tenant_untouched",))):
        names = [line["name"] for line in oracle if line["tenant"] == tenant]
        assert sorted(names) == sorted(ORACLE_CHECKS + extra), tenant
    assert _checks("oracle_summary") == [{"check": "oracle_summary", "result": "PASS", "exit": 0}]


def test_the_counts_acme_did_work_and_globex_is_untouched() -> None:
    counts = {document["tenant"]: document for document in _checks("oracle_count")}
    assert set(counts) == {"acme", "globex"}
    assert counts["acme"] == {
        "check": "oracle_count",
        "tenant": "acme",
        "requests": 20,
        "refunds": 4,
        "pending_approvals": 3,
    }
    assert counts["globex"] == {
        "check": "oracle_count",
        "tenant": "globex",
        "requests": 0,
        "refunds": 0,
        "pending_approvals": 0,
    }


def test_the_last_line_is_the_summary_pass_with_no_timeout_and_no_error() -> None:
    assert _documents()[-1] == {
        "check": "summary",
        "result": "PASS",
        "ran": list(RAN),
        "timeout": [],
        "error": [],
        "not_run": list(NOT_RUN),
        "oracle": "PASS",
    }


def test_the_note_records_the_hash_the_provenance_and_every_line() -> None:
    note = NOTE.read_text(encoding="utf-8")
    quoted = re.findall(r"\b[0-9a-f]{64}\b", note)
    digest = hashlib.sha256(EVIDENCE.read_bytes()).hexdigest()
    assert digest in quoted  # the note quotes the computed sha256
    assert COMMIT in note and MODEL in note
    assert DOCKER_SERVER in note and UTC in note
    assert EVIDENCE.name in note
    for scenario in _checks("scenario"):
        if scenario["status"] == "RAN":
            row = f"| {scenario['id']} | RAN | {scenario['exit']} | {scenario['messages']} | "
            assert row + f"`{scenario['transcript_sha256'][:12]}…` |" in note, scenario["id"]
        else:
            assert f"| {scenario['id']} | NOT_RUN | — | — | covered by integration |" in note
    for line in _checks("oracle"):
        assert f"`{line['name']}`" in note, line["name"]
    for phrase in ("What this proves", "What this does not prove", "R3b", "T27"):
        assert phrase in note, phrase
