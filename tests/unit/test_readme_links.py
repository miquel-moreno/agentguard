"""TASK-032 (P4-C2 docs): the README quickstart.

- every relative link of README.md (and of CHANGELOG.md, SECURITY.md, docs/RELEASE.md,
  which it links to, and of its Spanish translation README.es.md, TASK-034) resolves to
  a file or directory of the repository;
- every UUID the quickstart sends is the seeded id of the order its comment names
  (`agentguard.seed.seed_id`), so the commands work on a freshly seeded dev stack;
- the commands use the real routes, tool name and headers, and no credential: keys come
  from the keys CLI into shell variables, never as literals.

Files are read when a test runs, never at import (the tests image carries no README).
"""

import re
from pathlib import Path

import pytest

from agentguard.seed import seed_id

ROOT = Path(__file__).resolve().parents[2]
LINKED_DOCS = ("README.md", "README.es.md", "CHANGELOG.md", "SECURITY.md", "docs/RELEASE.md")
_LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)\)")
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _text(name: str) -> str:
    """Read when a test runs (the unit tests run on a checkout; a missing file fails)."""
    return (ROOT / name).read_text(encoding="utf-8")


def _quickstart_steps() -> list[str]:
    """The quickstart's code block, one string per numbered `# N.` step."""
    section = _text("README.md").split("## Quickstart", 1)[1].split("\n## ", 1)[0]
    block = section.split("```sh\n", 1)[1].split("```", 1)[0]
    return re.split(r"(?m)^(?=# \d+\. )", block)[1:]


def _relative_links(name: str) -> list[str]:
    links = []
    for target in _LINK.findall(_text(name)):
        if re.match(r"[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
            continue
        links.append(target.split("#", 1)[0])
    return links


@pytest.mark.parametrize("name", LINKED_DOCS)
def test_every_relative_link_resolves(name: str) -> None:
    links = _relative_links(name)
    assert links, f"{name} has no relative link"
    base = (ROOT / name).parent
    missing = [link for link in links if not (base / link).exists()]
    assert missing == [], f"{name}: {missing}"


def test_the_readme_links_the_documents_the_brief_names() -> None:
    links = {link.rstrip("/") for link in _relative_links("README.md")}
    for required in (
        "docs/GUARANTEES.md",
        "docs/THREAT_MODEL.md",
        "docs/DEMO.md",
        "docs/audits",
        "docs/evidence",
        "CHANGELOG.md",
        "docs/RELEASE.md",
        "SECURITY.md",
        "LICENSE",
    ):
        assert required in links, required


def test_the_quickstart_ids_are_the_seeded_orders_its_comments_name() -> None:
    steps = _quickstart_steps()
    assert [s.split(".", 1)[0] for s in steps] == [f"# {n}" for n in range(1, 9)]
    expected = {
        str(seed_id("acme/order-1")): "order-1",
        str(seed_id("acme/order-4")): "order-4",
        str(seed_id("acme/order-2")): "order-2",
    }
    assert _UUID.findall("".join(steps)) == list(expected)
    for step in steps:
        comment = "".join(line for line in step.splitlines() if line.startswith("#"))
        for found in _UUID.findall(step):
            assert expected[found] in comment, step


def test_the_quickstart_uses_the_real_api_and_no_literal_key() -> None:
    text = _text("README.md")
    quickstart = "".join(_quickstart_steps())
    assert quickstart.count("-H 'Idempotency-Key: quickstart-") == 3
    assert quickstart.count('"tool":"refund.create","version":1') == 3
    assert quickstart.count('-H "Authorization: Bearer $AGENT_KEY"') == 4
    assert quickstart.count('-H "Authorization: Bearer $REVIEWER_KEY"') == 2
    assert "agentguard.cli.keys issue --tenant acme --agent support-bot" in quickstart
    assert "agentguard.cli.keys issue --tenant acme --reviewer reviewer-alice" in quickstart
    assert "agentguard.cli.audit trace --tenant acme --request" in quickstart
    assert "/v1/approvals/$APPROVAL_ID/approve" in quickstart
    assert re.search(r"Bearer [A-Za-z0-9_]{16,}", quickstart) is None
    assert "sk-ant" not in text
