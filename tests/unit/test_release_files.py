"""TASK-032 (P4-C1/C2/C3): the files of the v0.1.0 release.

- LICENSE is the unmodified Apache License 2.0 text (its canonical sha256) and NOTICE
  names the project;
- the version is 0.1.0 and CHANGELOG.md has its `0.1.0 (unreleased)` entry, Phases 0-4;
- SECURITY.md: private advisory reporting, synthetic demo scope, no bounty;
- docs/RELEASE.md names the four CI jobs exactly as `.github/workflows/ci.yml` does (the
  required checks of branch protection), every step of the v0.1.0 checklist, and a
  read-only `git ls-remote` command for every action the workflow uses (SHA pinning is
  deferred to TASK-033, so the workflow still uses major tags);
- no release file holds a realistic model key.

Files are read when a test runs, never at import.
"""

import hashlib
import re
import tomllib
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
APACHE_2_SHA256 = "c71d239df91726fc519c6eb72d318ec65820627232b2f796219e87dcf35d0ab4"


def _text(name: str) -> str:
    """Read when a test runs (the unit tests run on a checkout; a missing file fails)."""
    return (ROOT / name).read_text(encoding="utf-8")


def test_the_license_is_the_unmodified_apache_2_text() -> None:
    digest = hashlib.sha256((ROOT / "LICENSE").read_bytes()).hexdigest()
    assert digest == APACHE_2_SHA256


def test_notice_names_the_project_and_the_license() -> None:
    notice = _text("NOTICE")
    assert notice.startswith("AgentGuard\n")
    assert "Apache License, Version 2.0" in notice


def test_the_version_is_0_1_0() -> None:
    project = tomllib.loads(_text("pyproject.toml"))["project"]
    assert project["version"] == "0.1.0"


def test_the_changelog_has_the_unreleased_0_1_0_entry_for_phases_0_to_4() -> None:
    changelog = _text("CHANGELOG.md")
    assert changelog.startswith("# Changelog\n")
    headings = re.findall(r"^## (.+)$", changelog, flags=re.MULTILINE)
    assert headings[0] == "0.1.0 (unreleased)"
    entry = changelog.split("## 0.1.0 (unreleased)", 1)[1].split("\n## ", 1)[0]
    for phase in ("Phase 0", "Phase 1", "Phase 2", "Phase 3", "Phase 4"):
        assert phase in entry, phase


def test_security_policy_says_private_advisory_synthetic_scope_no_bounty() -> None:
    security = _text("SECURITY.md")
    assert "/security/advisories/new" in security
    assert "synthetic" in security
    assert "no bug bounty" in security.lower()
    assert "do not open a public issue" in security.lower()


def _ci() -> dict[str, object]:
    document = yaml.safe_load(_text(".github/workflows/ci.yml"))
    assert isinstance(document, dict)
    return document


def test_release_names_the_four_ci_jobs_as_required_checks() -> None:
    release = _text("docs/RELEASE.md")
    jobs = _ci()["jobs"]
    assert isinstance(jobs, dict)
    names = [job["name"] for job in jobs.values()]
    assert len(names) == 4
    for name in names:
        assert f"`{name}`" in release, name
    for setting in (
        "Require status checks to pass",
        "Require linear history",
        "Allow force pushes",
        "Allow deletions",
        "Do not allow bypassing the above settings",
    ):
        assert setting in release, setting


def test_release_has_every_step_of_the_v0_1_0_checklist() -> None:
    release = _text("docs/RELEASE.md")
    for step in (
        "p4-b3-run.jsonl",
        "TASK-033",
        "gitleaks git",
        "git tag -a v0.1.0",
        "git push origin v0.1.0",
        "CHANGELOG.md",
        ".mailmap",
    ):
        assert step in release, step


def test_release_has_a_read_only_sha_lookup_for_every_action_the_workflow_uses() -> None:
    release = _text("docs/RELEASE.md")
    workflow = _text(".github/workflows/ci.yml")
    actions = sorted(set(re.findall(r"uses: ([\w.-]+/[\w.-]+)@(v\d+)", workflow)))
    assert actions, "no action in the workflow"
    for action, major in actions:
        command = f"git ls-remote https://github.com/{action} 'refs/tags/{major}*'"
        assert command in release, command
    assert "TASK-033" in release


@pytest.mark.parametrize(
    "name", ["README.md", "CHANGELOG.md", "SECURITY.md", "NOTICE", "docs/RELEASE.md"]
)
def test_no_release_file_holds_a_model_key(name: str) -> None:
    text = _text(name)
    assert "sk-ant" not in text
    assert (
        re.search(r"ANTHROPIC_API_KEY=(?!<ANTHROPIC_API_KEY>|%s|probe-not-a-key)\S", text) is None
    )
