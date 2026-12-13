"""TASK-032 (P4-C1/C2/C3): the files of the v0.1.0 release.

- LICENSE is the unmodified Apache License 2.0 text (its canonical sha256) and NOTICE
  names the project;
- the version is 0.1.1 (TASK-035), `pyproject.toml` declares the license as the SPDX
  expression `Apache-2.0` with LICENSE and NOTICE as license files (TASK-033), and
  CHANGELOG.md has its `0.1.1 (2026-12-12)` entry first (TASK-035: the PR-01 fix, the
  claims, the evidence clarification, branch protection; dated in TASK-035b), then the
  released `0.1.0 (2026-12-12)` entry, Phases 0-4, the real-model run and the SHA pins,
  and the word "unreleased" nowhere;
- SECURITY.md: private advisory reporting, synthetic demo scope, no bounty;
- docs/RELEASE.md names the four CI jobs exactly as `.github/workflows/ci.yml` does (the
  required checks of branch protection), the v0.1.0 checklist in the owner's order
  (TASK-033: commit, gitleaks, push, CI; tag; release; noreply check; public; branch
  protection; superseded Dependabot PRs), how Dependabot PRs are reviewed, and a
  read-only `git ls-remote` command for every action the workflow pins (the pins
  themselves: tests/unit/test_ci_workflow.py);
- no release file holds a realistic model key;
- the build fix of TASK-033: `license-files` makes uv_build fail ("`project.license-files`
  glob `LICENSE` did not match any files", exit 2) wherever the project itself is built,
  editable or not. So every Dockerfile stage whose `uv sync` installs the project (no
  `--no-install-project`: the `--no-editable` runtime and agent stages, and the test
  stage's editable sync) has LICENSE and NOTICE copied in before that RUN, and
  .dockerignore excludes neither.

Files are read when a test runs, never at import.
"""

import fnmatch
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


def test_the_version_is_0_1_1() -> None:
    project = tomllib.loads(_text("pyproject.toml"))["project"]
    assert project["version"] == "0.1.1"


def test_pyproject_declares_the_apache_2_license_and_its_files() -> None:
    project = tomllib.loads(_text("pyproject.toml"))["project"]
    assert project["license"] == "Apache-2.0"  # PEP 639 SPDX expression, not a table
    assert project["license-files"] == ["LICENSE", "NOTICE"]
    for name in project["license-files"]:
        assert (ROOT / name).is_file(), name
    classifiers = project.get("classifiers", [])
    assert not [c for c in classifiers if c.startswith("License ::")]  # PEP 639 forbids both


LICENSE_FILES = ("LICENSE", "NOTICE")


def _dockerfile_instructions(text: str) -> list[str]:
    """One string per instruction: comments dropped, `\\` continuations joined."""
    instructions: list[str] = []
    pending = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not pending and (not line or line.startswith("#")):
            continue
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        instructions.append(pending + line)
        pending = ""
    assert not pending, "a continuation runs off the end of the Dockerfile"
    return instructions


def _builds_project(keyword: str, rest: str) -> bool:
    """A `RUN uv sync` that installs the project itself (editable or not)."""
    return (
        keyword.upper() == "RUN"
        and re.search(r"\buv sync\b", rest) is not None
        and "--no-install-project" not in rest.split()
    )


def _project_syncs_missing_license_files(text: str) -> list[tuple[str, str, list[str]]]:
    """(stage, RUN, missing files) for each `uv sync` that builds the project.

    A stage inherits what its parent stage copied (`FROM <stage>`). `COPY --from=…`
    copies from another image, never the build context, so it does not count.
    """
    copied: dict[str, set[str]] = {}
    stage = ""
    violations: list[tuple[str, str, list[str]]] = []
    for instruction in _dockerfile_instructions(text):
        keyword, _, rest = instruction.partition(" ")
        words = rest.split()
        if keyword.upper() == "FROM":
            parent = words[0]
            stage = words[2] if len(words) >= 3 and words[1].upper() == "AS" else parent
            copied[stage] = set(copied.get(parent, set()))
        elif keyword.upper() == "COPY" and not any(w.startswith("--from") for w in words):
            sources = [w for w in words[:-1] if not w.startswith("--")]
            copied[stage].update(Path(source).name for source in sources)
        elif _builds_project(keyword, rest):
            missing = [name for name in LICENSE_FILES if name not in copied[stage]]
            if missing:
                violations.append((stage, rest, missing))
    return violations


def _project_sync_stages(text: str) -> list[str]:
    stages = []
    stage = ""
    for instruction in _dockerfile_instructions(text):
        keyword, _, rest = instruction.partition(" ")
        words = rest.split()
        if keyword.upper() == "FROM":
            stage = words[2] if len(words) >= 3 else words[0]
        elif _builds_project(keyword, rest):
            stages.append(stage)
    return stages


def test_every_stage_that_builds_the_project_copies_the_license_files_first() -> None:
    dockerfile = _text("Dockerfile")
    # Not vacuous: the five stages that build the project, four of them --no-editable.
    assert _project_sync_stages(dockerfile) == ["runtime", "agent", "console", "browser", "test"]
    assert len(re.findall(r"^RUN uv sync .*--no-editable$", dockerfile, re.MULTILINE)) == 4
    assert _project_syncs_missing_license_files(dockerfile) == []


def test_the_license_file_check_catches_a_stage_without_them() -> None:
    """Positive control: the Dockerfile of the failed owner build (TASK-033, before the fix)."""
    broken = (
        "FROM python:3.12.16-slim AS base\n"
        "COPY --from=ghcr.io/astral-sh/uv:0.13.13 /uv /uvx /bin/\n"
        "COPY pyproject.toml uv.lock .python-version ./\n"
        "FROM base AS runtime\n"
        "RUN uv sync --frozen --no-dev --no-install-project\n"
        "COPY src ./src\n"
        "RUN uv sync --frozen --no-dev --no-editable\n"
        "FROM base AS fixed\n"
        "COPY LICENSE NOTICE ./\n"
        "RUN uv sync --frozen --no-dev --no-editable\n"
        "FROM base AS late\n"
        "RUN uv sync \\\n    --frozen\n"
        "COPY LICENSE NOTICE ./\n"
    )
    assert _project_syncs_missing_license_files(broken) == [
        ("runtime", "uv sync --frozen --no-dev --no-editable", ["LICENSE", "NOTICE"]),
        ("late", "uv sync  --frozen", ["LICENSE", "NOTICE"]),
    ]


def test_dockerignore_does_not_exclude_the_license_files() -> None:
    patterns = [
        line.strip()
        for line in _text(".dockerignore").splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert patterns
    for pattern in patterns:
        bare = pattern.lstrip("!").removeprefix("/").removeprefix("**/")
        for name in LICENSE_FILES:
            assert not fnmatch.fnmatch(name, bare), (pattern, name)


def test_the_changelog_has_the_dated_0_1_0_entry_for_phases_0_to_4() -> None:
    changelog = _text("CHANGELOG.md")
    assert changelog.startswith("# Changelog\n")
    headings = re.findall(r"^## (.+)$", changelog, flags=re.MULTILINE)
    assert headings[:2] == ["0.1.1 (2026-12-12)", "0.1.0 (2026-12-12)"]  # TASK-035b
    assert "unreleased" not in changelog.lower()  # both entries released (TASK-035b)
    entry = changelog.split("## 0.1.0 (2026-12-12)", 1)[1].split("\n## ", 1)[0]
    for phase in ("Phase 0", "Phase 1", "Phase 2", "Phase 3", "Phase 4"):
        assert phase in entry, phase
    assert "docs/evidence/2026-12-12_P4-B3_real_model_run.md" in entry  # the real-model run
    assert "full commit SHAs" in entry  # the pins (P4-C3)


def test_the_changelog_has_the_0_1_1_entry() -> None:
    changelog = _text("CHANGELOG.md")
    entry = changelog.split("## 0.1.1 (2026-12-12)", 1)[1].split("\n## 0.1.0 ", 1)[0]
    for phrase in (
        "PR-01",
        "NEEDS_RECONCILIATION",
        "PRIOR_ATTEMPT_UNCERTAIN",
        "docs/evidence/2026-12-12_P4-B3_clarification.md",
        "ruleset",
        "Synthetic data and effects only",
    ):
        assert phrase in entry, phrase


def test_release_records_p4_c2_done_and_the_v0_1_1_checklist() -> None:
    release = _text("docs/RELEASE.md")
    for phrase in (
        "29362853",
        "release-tags",
        "9ab7f6b..6bd32f6",
        "git push origin HEAD:refs/heads/ci-check",
        "### The v0.1.1 checklist (TASK-035)",
        "git tag -a v0.1.1",
        "English and in Spanish",
        "uv lock",
    ):
        assert phrase in release, phrase
    v011 = release.split("### The v0.1.1 checklist (TASK-035)", 1)[1]
    assert v011.index("gitleaks git") < v011.index("ci-check") < v011.index("git tag -a v0.1.1")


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
    # TASK-040: the `browser` job exists but is not required until the owner makes it so
    # (docs/CI.md, "The browser job"); then it joins the others here and in RELEASE.md.
    not_required = {"browser"}
    assert not_required <= set(jobs)
    names = [job["name"] for key, job in jobs.items() if key not in not_required]
    assert len(names) == 4
    for name in names:
        assert f"`{name}`" in release, name
    for key in not_required:
        assert f"`{jobs[key]['name']}`" not in release, key
        assert f"`{jobs[key]['name']}`" in _text("docs/CI.md"), key
    for setting in (
        "Require status checks to pass",
        "Require linear history",
        "Allow force pushes",
        "Allow deletions",
        "Do not allow bypassing the above settings",
    ):
        assert setting in release, setting


def _checklist() -> str:
    release = _text("docs/RELEASE.md")
    assert "## 3. The v0.1.0 checklist" in release
    return release.split("## 3. The v0.1.0 checklist", 1)[1].split("\n## ", 1)[0]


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


def test_the_checklist_is_in_the_owners_order_for_a_private_free_plan_repository() -> None:
    checklist = _checklist()
    steps = re.findall(r"^(\d+)\. \*\*(.+?)\*\*", checklist, flags=re.MULTILINE)
    assert [number for number, _ in steps] == [str(n) for n in range(1, 8)]
    titles = [title for _, title in steps]
    markers = (
        "P4-C1",  # 1. TASK-033 committed, gitleaks, push, CI green on that SHA
        "tag",  # 2. the annotated tag, pushed from PowerShell
        "GitHub release",  # 3. the release from the tag
        "noreply",  # 4. every author and committer email, before going public
        "public",  # 5. make the repository public
        "P4-C2",  # 6. branch protection or a ruleset, once public
        "Dependabot",  # 7. close or rebase the superseded Dependabot PRs
    )
    for title, marker in zip(titles, markers, strict=True):
        assert marker in title, (title, marker)
    assert "git log --format='%ae %ce' | sort -u" in checklist  # read-only email check
    assert checklist.index("gitleaks git") < checklist.index("git tag -a v0.1.0")
    assert checklist.index("git tag -a v0.1.0") < checklist.index("Make public")


def test_release_documents_the_dependabot_review_and_the_superseded_prs() -> None:
    release = _text("docs/RELEASE.md")
    for phrase in (
        "one at a time",
        "CI green",
        "release notes",
        "updates the SHA and the `# vX.Y.Z` comment",
        "superseded",
    ):
        assert phrase in release, phrase


def test_release_has_a_read_only_sha_lookup_for_every_action_the_workflow_pins() -> None:
    release = _text("docs/RELEASE.md")
    workflow = _text(".github/workflows/ci.yml")
    actions = sorted(
        set(re.findall(r"uses: ([\w.-]+/[\w.-]+)@[0-9a-f]{40}  # (v\d+)\.\d+\.\d+", workflow))
    )
    assert len(actions) == 4, actions
    for action, major in actions:
        command = f"git ls-remote https://github.com/{action} 'refs/tags/{major}*'"
        assert command in release, command


@pytest.mark.parametrize(
    "name", ["README.md", "CHANGELOG.md", "SECURITY.md", "NOTICE", "docs/RELEASE.md"]
)
def test_no_release_file_holds_a_model_key(name: str) -> None:
    text = _text(name)
    assert "sk-ant" not in text
    assert (
        re.search(r"ANTHROPIC_API_KEY=(?!<ANTHROPIC_API_KEY>|%s|probe-not-a-key)\S", text) is None
    )
