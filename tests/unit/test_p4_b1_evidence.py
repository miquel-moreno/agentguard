"""TASK-032 (Phase 4, P4-B1 evidence): the owner's isolation-check output on `1269956`.

`docs/evidence/2026-12-11_P4-B1_isolation.jsonl` is the owner's copy of
`scripts/demo-isolation-check`'s output (byte-exact, never edited). This test recomputes
its sha256 (the value the note `2026-12-11_P4-B1_isolation.md` records), parses every
line, and checks what the note claims: the first line is the provenance of a clean tree
on the commit under test, every probe check (p1, p2, a-t) is PASS exactly once, and the
last line is the summary PASS with no residual. The check names come from the script
itself, so a check added to the probe without new evidence fails here.

Files are read inside the tests (never at import: tests/unit/test_no_import_time_io.py).
"""

import functools
import hashlib
import importlib.machinery
import importlib.util
import json
import re
from pathlib import Path
from types import ModuleType
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
EVIDENCE = ROOT / "docs" / "evidence" / "2026-12-11_P4-B1_isolation.jsonl"
NOTE = ROOT / "docs" / "evidence" / "2026-12-11_P4-B1_isolation.md"
SCRIPT = ROOT / "scripts" / "demo-isolation-check"
SHA256 = "b849fe262f14041e7639bb53af2834346af2ae4211f61c3499eb08233b742910"
COMMIT = "1269956b20348a2ca6e8f333d7e6949a49c1c2d7"
DOCKER_SERVER = "29.10.1"
UTC = "2026-12-11T19:20:06Z"


@functools.cache
def _script() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader("agentguard_isolation_check_p4b1", str(SCRIPT))
    spec = importlib.util.spec_from_loader("agentguard_isolation_check_p4b1", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def _documents() -> list[dict[str, Any]]:
    text = EVIDENCE.read_text(encoding="utf-8")
    assert text.endswith("\n") and "\r" not in text
    documents = []
    for line in text.splitlines():
        document = json.loads(line)  # every line is valid JSON
        assert isinstance(document, dict)
        documents.append(document)
    return documents


def test_the_evidence_file_is_the_owners_copy_byte_for_byte() -> None:
    assert hashlib.sha256(EVIDENCE.read_bytes()).hexdigest() == SHA256


def test_the_first_line_is_the_provenance_of_a_clean_tree_on_the_commit() -> None:
    provenance = _documents()[0]
    assert provenance["check"] == "provenance"
    assert provenance["commit"] == COMMIT
    assert provenance["clean"] is True
    assert provenance["allow_dirty"] is False
    assert provenance["docker_server"] == DOCKER_SERVER
    assert provenance["utc"] == UTC
    images = provenance["images"]
    assert set(images) == {"agent-sandbox", "egress-proxy", "app"}
    assert all(re.fullmatch(r"sha256:[0-9a-f]{64}", value) for value in images.values())


def test_every_probe_check_passed_exactly_once_and_in_the_probes_shape() -> None:
    script = _script()
    expected = {**script.POSITIVE_CHECKS, **script.SANDBOX_CHECKS}
    lines = _documents()[1:-1]
    seen = [document["check"] for document in lines]
    assert sorted(seen) == sorted(expected)  # p1, p2, a-t, each once, nothing else
    for document in lines:
        text = json.dumps(document, separators=(",", ":"))
        assert script.probe_line(text, expected) == document
        assert document["result"] == "PASS"
    dns = next(document for document in lines if document["check"] == "s")
    assert dns["reason"] == "NAME_NOT_RESOLVED"  # no DNS residual on this engine (T27)


def test_the_last_line_is_the_summary_pass_with_no_residual() -> None:
    summary = _documents()[-1]
    assert summary == {
        "check": "summary",
        "result": "PASS",
        "positive_exit": 0,
        "sandbox_exit": 0,
        "residual": [],
    }


def test_the_note_records_the_hash_the_provenance_and_every_check() -> None:
    note = NOTE.read_text(encoding="utf-8")
    assert SHA256 in note
    assert COMMIT in note
    assert DOCKER_SERVER in note and UTC in note
    assert EVIDENCE.name in note
    for document in _documents()[1:-1]:
        row = f"| {document['check']} | `{document['name']}` | {document['result']} | "
        assert row + f"`{document['reason']}` |" in note, document["check"]
