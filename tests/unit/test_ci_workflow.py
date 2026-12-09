"""U6 (TASK-021, gate C8): sanity of `.github/workflows/ci.yml` and `.github/dependabot.yml`,
parsed with `yaml.safe_load`.

- triggers `push` and `pull_request`; `permissions: contents: read` at the top and no job
  widens it; `concurrency` per ref;
- the jobs `verify`, `integration`, `smoke` and `secret-scan` exist on ubuntu-24.04;
- `verify` installs uv 0.13.13 (the Dockerfile's pin), takes Python from
  `.python-version`, runs `uv sync --frozen` and `make verify`, writes JUnit and
  `versions.txt` and uploads them;
- `integration` runs the owner's procedure (`docker compose --profile test build`, then
  `… run --rm … tests`), records the PostgreSQL image digest, sets
  AGENTGUARD_EVIDENCE_DIR, uploads always and runs `docker compose … down -v` with
  `if: always()`;
- `smoke` runs `python3 scripts/smoke --docker docker` and uploads its JSON lines;
- `secret-scan` checks out with `fetch-depth: 0` and runs gitleaks with `.gitleaks.toml`;
- no `secrets.` reference anywhere; every action is pinned to a major tag with a comment;
- Dependabot: github-actions and uv, weekly.
"""

import functools
import re
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
DEPENDABOT = ROOT / ".github" / "dependabot.yml"
JOBS = ("verify", "integration", "smoke", "secret-scan")


@functools.cache
def _text() -> str:
    """Read when a test runs, never at import (the tests image does not carry .github)."""
    return WORKFLOW.read_text(encoding="utf-8")


def _workflow() -> dict[Any, Any]:
    document = yaml.safe_load(_text())
    assert isinstance(document, dict)
    return document


def _job(name: str) -> dict[str, Any]:
    job = _workflow()["jobs"][name]
    assert isinstance(job, dict)
    return job


def _steps(name: str) -> list[dict[str, Any]]:
    steps = _job(name)["steps"]
    assert isinstance(steps, list)
    return steps


def _runs(name: str) -> str:
    return "\n".join(str(step.get("run", "")) for step in _steps(name))


def _uses(name: str, action: str) -> list[dict[str, Any]]:
    return [s for s in _steps(name) if str(s.get("uses", "")).startswith(action + "@")]


# --- top level ----------------------------------------------------------------------------


def test_triggers() -> None:
    document = _workflow()
    # YAML 1.1 reads the bare key `on` as the boolean true.
    triggers = document.get("on", document.get(True))
    assert isinstance(triggers, dict)
    assert set(triggers) == {"push", "pull_request"}


def test_permissions_are_read_only_everywhere() -> None:
    assert _workflow()["permissions"] == {"contents": "read"}
    for name in _workflow()["jobs"]:
        assert "permissions" not in _job(name), name


def test_concurrency_per_ref() -> None:
    concurrency = _workflow()["concurrency"]
    assert "${{ github.ref }}" in concurrency["group"]
    assert concurrency["cancel-in-progress"] is True


def test_the_jobs_exist() -> None:
    assert set(_workflow()["jobs"]) == set(JOBS)
    for name in JOBS:
        assert _job(name)["runs-on"] == "ubuntu-24.04", name
        assert isinstance(_job(name)["timeout-minutes"], int), name


def test_no_secret_is_referenced() -> None:
    assert "secrets." not in _text()
    assert "secrets[" not in _text()


def test_every_action_is_an_official_major_tag_with_a_comment() -> None:
    lines = [line for line in _text().splitlines() if re.search(r"\buses:", line)]
    assert lines
    for line in lines:
        match = re.search(r"uses:\s*([\w.-]+/[\w.-]+)@(\S+)", line)
        assert match, line
        owner = match.group(1).split("/")[0]
        assert owner in {"actions", "astral-sh"}, line
        assert re.fullmatch(r"v[0-9]+", match.group(2)), line
        assert "#" in line.split("@", 1)[1], line  # the comment on the same line


def test_checkout_never_persists_credentials() -> None:
    for name in JOBS:
        [checkout] = _uses(name, "actions/checkout")
        assert checkout["with"]["persist-credentials"] is False, name


# --- verify -------------------------------------------------------------------------------


def test_verify() -> None:
    [uv] = _uses("verify", "astral-sh/setup-uv")
    assert str(uv["with"]["version"]) == "0.13.13"
    assert "ghcr.io/astral-sh/uv:0.13.13" in (ROOT / "Dockerfile").read_text(encoding="utf-8")
    [python] = _uses("verify", "actions/setup-python")
    assert python["with"]["python-version-file"] == ".python-version"
    runs = _runs("verify")
    assert "uv sync --frozen" in runs
    assert "make verify" in runs
    assert re.search(r"uv run pytest tests/unit -q .*--junitxml=", runs)
    assert "versions.txt" in runs
    [upload] = _uses("verify", "actions/upload-artifact")
    assert upload["if"] == "always()"


# --- integration --------------------------------------------------------------------------


def test_integration_runs_the_owner_procedure() -> None:
    runs = _runs("integration")
    assert "docker compose --profile test build" in runs
    assert re.search(r"docker compose --profile test run --rm .*tests", runs, re.S)
    assert "PYTEST_ADDOPTS=--junitxml=" in runs
    assert "AGENTGUARD_EVIDENCE_DIR=" in runs
    assert "integration.log" in runs


def test_integration_records_the_postgres_digest() -> None:
    runs = _runs("integration")
    assert "docker image inspect" in runs
    assert "RepoDigests" in runs
    assert "versions.txt" in runs


def test_integration_never_exports_the_database_server_logs() -> None:
    # TASK-022 (second external review R05): the services are named, `db` is not one.
    runs = _runs("integration").splitlines()
    logs = [line for line in runs if "compose" in line and " logs" in line]
    assert len(logs) == 1
    command = logs[0].split("logs", 1)[1].split(">", 1)[0].replace("\\", " ").split()
    assert command[0] == "--no-color"
    services = command[1:]
    assert services and "db" not in services
    assert set(services) <= {"migrate", "executor", "app", "tests"}
    assert "services.log" in _runs("integration")


def test_the_tests_image_versions_capture_stdout_only() -> None:
    # TASK-022: Compose writes progress to stderr; the recorded value is the version only.
    runs = _runs("integration")
    for key in ("tests_image_python=", "tests_image_uv="):
        [line] = [line for line in runs.splitlines() if key in line]
        assert "2>/dev/null" in line and "2>&1" not in line, key


def test_integration_uploads_and_tears_down_always() -> None:
    [upload] = _uses("integration", "actions/upload-artifact")
    assert upload["if"] == "always()"
    teardown = [
        s
        for s in _steps("integration")
        if re.search(r"docker compose( --profile \w+)? down -v", str(s.get("run", "")))
    ]
    assert teardown and all(s["if"] == "always()" for s in teardown)
    assert _steps("integration")[-1] in teardown  # the very last step


# --- smoke and secret scan ----------------------------------------------------------------


def test_smoke() -> None:
    runs = _runs("smoke")
    assert re.search(r"python3 scripts/smoke --docker docker --evidence \S+", runs)
    [upload] = _uses("smoke", "actions/upload-artifact")
    assert upload["if"] == "always()"
    assert _steps("smoke")[-1]["if"] == "always()"
    assert "down -v" in str(_steps("smoke")[-1]["run"])


def test_secret_scan_covers_the_full_history_with_the_repo_config() -> None:
    [checkout] = _uses("secret-scan", "actions/checkout")
    assert checkout["with"]["fetch-depth"] == 0
    runs = _runs("secret-scan")
    image = _workflow()["env"]["GITLEAKS_IMAGE"]
    assert re.fullmatch(r"ghcr\.io/gitleaks/gitleaks:v[0-9]+\.[0-9]+\.[0-9]+", image)
    assert '"${GITLEAKS_IMAGE}" git ' in runs
    assert "--config /repo/.gitleaks.toml" in runs
    assert " git " in runs  # history mode, never `dir` (it would read untracked files)


# --- dependabot ---------------------------------------------------------------------------


@pytest.mark.parametrize("ecosystem", ["github-actions", "uv"])
def test_dependabot_weekly(ecosystem: str) -> None:
    document = yaml.safe_load(DEPENDABOT.read_text(encoding="utf-8"))
    assert document["version"] == 2
    [update] = [u for u in document["updates"] if u["package-ecosystem"] == ecosystem]
    assert update["directory"] == "/"
    assert update["schedule"]["interval"] == "weekly"
