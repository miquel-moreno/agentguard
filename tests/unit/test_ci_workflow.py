"""U6 (TASK-021, gate C8): sanity of `.github/workflows/ci.yml` and `.github/dependabot.yml`,
parsed with `yaml.safe_load`.

- triggers `push` and `pull_request`; `permissions: contents: read` at the top and no job
  widens it; `concurrency` per ref;
- the jobs `verify`, `integration`, `smoke`, `browser` and `secret-scan` exist on
  ubuntu-24.04;
- `verify` installs uv 0.13.13 (the Dockerfile's pin), takes Python from
  `.python-version`, runs `uv sync --frozen` and `make verify`, writes JUnit and
  `versions.txt` and uploads them;
- `integration` runs the owner's procedure (`docker compose --profile test build`, then
  `… run --rm … tests`), records the PostgreSQL image digest, sets
  AGENTGUARD_EVIDENCE_DIR, uploads always and runs `docker compose … down -v` with
  `if: always()`;
- `smoke` runs `python3 scripts/smoke --docker docker` and uploads its JSON lines;
- `browser` (TASK-040) runs the owner's `scripts/console-browser`, whose exit status is the
  step's, and uploads its output folder always;
- `secret-scan` checks out with `fetch-depth: 0` and runs gitleaks with `.gitleaks.toml`;
- no `secrets.` reference anywhere; every action in every workflow is pinned to a full
  commit SHA with its `# vX.Y.Z` comment, the four actions to the SHAs looked up by the
  owner (TASK-033, P4-C3);
- Dependabot: github-actions and uv, weekly;
- exit status (TASK-025): see the section of that name below.
"""

import functools
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
DEPENDABOT = ROOT / ".github" / "dependabot.yml"
JOBS = ("verify", "integration", "smoke", "browser", "secret-scan")
BASH = shutil.which("bash") or "/bin/bash"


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


# TASK-033 (P4-C3): every action pinned to the full commit SHA of a release, its version as
# the comment (the form Dependabot keeps current). The SHAs are the owner's read-only
# `git ls-remote` lookups of 2026-12-12 (docs/RELEASE.md §2), every tag lightweight, the
# highest full version of each major; a wrong character fails CI with "action not found".
PINNED_USES = re.compile(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}  # v\d+\.\d+\.\d+")
EXPECTED_PINS = {
    "actions/checkout": ("11d5960a326750d5838078e36cf38b85af677262", "v4.4.0"),
    "actions/setup-python": ("a26af69be951a213d495a4c3e4e4022e16d87065", "v5.6.0"),
    "astral-sh/setup-uv": ("d0cc045d04ccac9d8b7881df0226f9e82c39688e", "v6.8.0"),
    "actions/upload-artifact": ("ea165f8d65b6e75b540449e92b4886f43607fa02", "v4.6.2"),
}


def _workflow_files() -> list[Path]:
    files = sorted(WORKFLOW.parent.glob("*.y*ml"))
    assert WORKFLOW in files
    return files


def _uses_values(text: str) -> list[str]:
    """The raw text after `uses: ` on every line that has it (comment included)."""
    values = []
    for line in text.splitlines():
        match = re.fullmatch(r"\s*(?:- )?uses:\s(.*)", line)
        if match:
            values.append(match.group(1))
        else:
            assert "uses:" not in line, line  # no other spelling slips past the check
    return values


def _is_pinned(value: str) -> bool:
    return PINNED_USES.fullmatch(value) is not None


def test_every_action_in_every_workflow_is_pinned_to_a_full_sha_with_its_version() -> None:
    for path in _workflow_files():
        values = _uses_values(path.read_text(encoding="utf-8"))
        assert values, path.name
        for value in values:
            assert _is_pinned(value), f"{path.name}: {value}"
            owner = value.split("/", 1)[0]
            assert owner in {"actions", "astral-sh"}, value  # official actions only


def test_the_four_actions_are_pinned_to_exactly_the_looked_up_shas() -> None:
    seen: set[str] = set()
    for path in _workflow_files():
        for value in _uses_values(path.read_text(encoding="utf-8")):
            action, rest = value.split("@", 1)
            sha, version = rest.split("  # ", 1)
            assert action in EXPECTED_PINS, value
            assert (sha, version) == EXPECTED_PINS[action], value
            seen.add(action)
    assert seen == set(EXPECTED_PINS)


@pytest.mark.parametrize(
    "value",
    [
        "actions/checkout@v4",
        "actions/checkout@v4  # official",
        "actions/checkout@v4.4.0  # v4.4.0",
        "actions/checkout@11d5960a326750d5838078e36cf38b85af677262",
        "actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0",
        "actions/checkout@11d5960a326750d5838078e36cf38b85af67726  # v4.4.0",
        "actions/checkout@11D5960A326750D5838078E36CF38B85AF677262  # v4.4.0",
        "actions/checkout@11d5960a326750d5838078e36cf38b85af677262  # v4",
        "actions/checkout@11d5960a326750d5838078e36cf38b85af677262  # v4.4.0 official",
        "checkout@11d5960a326750d5838078e36cf38b85af677262  # v4.4.0",
    ],
)
def test_the_pin_checker_refuses_a_tag_or_a_malformed_pin(value: str) -> None:
    assert not _is_pinned(value)
    assert not _is_pinned(_uses_values(f"      - uses: {value}")[0])


def test_the_pin_checker_accepts_the_pinned_form() -> None:
    value = "actions/checkout@11d5960a326750d5838078e36cf38b85af677262  # v4.4.0"
    assert _is_pinned(value)
    assert _uses_values(f"        uses: {value}") == [value]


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
    assert set(services) <= {"migrate", "executor", "app", "console", "tests"}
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


# --- browser (TASK-040) ---------------------------------------------------------------------

BROWSER_STEP = "Browser tests (owner procedure)"


def test_browser_runs_the_owner_script_and_nothing_hides_its_status() -> None:
    assert _job("browser")["name"] == "browser (Playwright)"
    # The whole step is this command: no pipe, no `||`, so its status is the script's.
    assert _step("browser", BROWSER_STEP)["run"] == (
        "bash scripts/console-browser --docker docker --out browser-out"
    )
    assert (ROOT / "scripts" / "console-browser").is_file()
    for step in _steps("browser"):
        assert "continue-on-error" not in step, step["name"]
    assert "continue-on-error" not in _job("browser")


def test_browser_uploads_and_tears_down_always() -> None:
    [upload] = _uses("browser", "actions/upload-artifact")
    assert upload["if"] == "always()"
    assert upload["with"]["path"] == "browser-out/"
    assert upload["with"]["if-no-files-found"] == "error"
    last = _steps("browser")[-1]
    assert last["if"] == "always()"
    assert "-p agentguard-browser --profile browser down -v" in str(last["run"])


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


# --- exit status (TASK-025) ---------------------------------------------------------------
#
# Without a `shell`, GitHub runs a Linux `run:` step as `bash -e {0}`: no pipefail, so
# `cmd | tee log || status=$?` records the status of `tee` (0) whatever `cmd` returned.
# CI run #10 (`071c378`) recorded `gitleaks exit=0` and went green with one leak found.
# With `shell: bash` GitHub runs `bash --noprofile --norc -eo pipefail {0}`.

GITHUB_BASH = (BASH, "--noprofile", "--norc", "-eo", "pipefail")  # `shell: bash`
GITHUB_DEFAULT = (BASH, "-e")  # no `shell` anywhere (GitHub's Linux default)


def _effective_shell(job: str, step: dict[str, Any]) -> str | None:
    """The shell GitHub resolves for a step: the step's, else the job's, else the workflow's."""
    for scope in (step, _job(job).get("defaults", {}).get("run", {}), _defaults_run()):
        if "shell" in scope:
            return str(scope["shell"])
    return None


def _defaults_run() -> dict[str, Any]:
    run = _workflow().get("defaults", {}).get("run", {})
    assert isinstance(run, dict)
    return run


def _run_steps() -> list[tuple[str, dict[str, Any]]]:
    return [(job, step) for job in JOBS for step in _steps(job) if "run" in step]


def _step(job: str, name: str) -> dict[str, Any]:
    [step] = [s for s in _steps(job) if s.get("name") == name]
    return step


def _pipes(script: str) -> int:
    """Count the pipes of a shell script with a small tokenizer (not a regex).

    A `|` counts as a pipe unless it is:
    - inside single quotes, or inside double quotes outside a `$(…)` (a `$(…)` is a real
      command line, so a pipe inside it counts, also within double quotes);
    - escaped by a backslash;
    - in a comment (`#` at the start of a word, outside quotes, to the end of the line);
    - part of `||` (logical or);
    - inside arithmetic `$((…))` (bitwise or);
    - the `>|` redirection.
    `|&` counts. Backticks and here-documents are refused (ValueError): the workflow uses
    neither, and this tokenizer does not model them. Unbalanced quoting is refused too.
    """
    if re.search(r"<<(?!<)", script):
        raise ValueError("here-documents are not supported")
    count = 0
    i = 0
    # Frames: [kind, depth]; kind is top | subst | squote | dquote | arith.
    stack: list[list[Any]] = [["top", 0]]
    while i < len(script):
        c = script[i]
        frame = stack[-1]
        kind = frame[0]
        if kind == "squote":
            if c == "'":
                stack.pop()
            i += 1
            continue
        if kind == "dquote":
            if c == "\\":
                i += 2
            elif c == '"':
                stack.pop()
                i += 1
            elif script.startswith("$((", i):
                stack.append(["arith", 0])
                i += 3
            elif script.startswith("$(", i):
                stack.append(["subst", 0])
                i += 2
            elif c == "`":
                raise ValueError("backticks are not supported")
            else:
                i += 1
            continue
        if kind == "arith":
            if script.startswith("))", i) and frame[1] == 0:
                stack.pop()
                i += 2
                continue
            frame[1] += {"(": 1, ")": -1}.get(c, 0)
            i += 1
            continue
        # top or subst: command text
        if c == "\\":
            i += 2
            continue
        if c == "#" and (i == 0 or script[i - 1] in " \t\n;&|("):
            end = script.find("\n", i)
            i = len(script) if end < 0 else end
            continue
        if c == "'":
            stack.append(["squote", 0])
        elif c == '"':
            stack.append(["dquote", 0])
        elif script.startswith("$((", i):
            stack.append(["arith", 0])
            i += 3
            continue
        elif script.startswith("$(", i):
            stack.append(["subst", 0])
            i += 2
            continue
        elif c == "`":
            raise ValueError("backticks are not supported")
        elif c == "(" and kind == "subst":
            frame[1] += 1
        elif c == ")" and kind == "subst":
            if frame[1] == 0:
                stack.pop()
            else:
                frame[1] -= 1
        elif c == "|":
            if script.startswith("||", i):
                i += 2
                continue
            if not (i > 0 and script[i - 1] == ">"):
                count += 1
        i += 1
    if stack != [["top", 0]]:
        raise ValueError("unbalanced quoting or substitution")
    return count


@pytest.mark.parametrize(
    ("script", "expected"),
    [
        ("a | b", 1),
        ("a|b|c", 2),
        ("a |& b", 1),
        ("a || b", 0),
        ("a >| f", 0),
        ("echo 'a | b'", 0),
        ('echo "a | b"', 0),
        ("echo a\\|b", 0),
        ("# a | b\nc", 0),
        ("echo x # a | b", 0),
        ("echo ${#x} | b", 1),
        ('x="$(a | b)"', 1),
        ('x="$(a "|" b)"', 0),
        ('x="$(a "$(b | c)")"', 1),
        ("exit $(( a | b ))", 0),
        ("exit $(( a || b ))", 0),
        ("{\n  echo a\n} | tee f", 1),
        ("a 2>&1 | tee f || status=$?", 1),
    ],
)
def test_the_pipe_tokenizer(script: str, expected: int) -> None:
    assert _pipes(script) == expected


@pytest.mark.parametrize("script", ["a `b | c`", "cat <<EOF\na\nEOF", "echo 'a", 'x="$(a'])
def test_the_pipe_tokenizer_refuses_what_it_does_not_model(script: str) -> None:
    with pytest.raises(ValueError):
        _pipes(script)


def test_the_default_shell_is_bash_with_pipefail() -> None:
    # TASK-025 test 1: GitHub then runs `bash --noprofile --norc -eo pipefail {0}`.
    assert _workflow().get("defaults") == {"run": {"shell": "bash"}}


def test_every_piped_step_starts_with_pipefail() -> None:
    """TASK-025 test 2 (defence in depth: correct even without the workflow default).

    Rule: every `run:` script in which `_pipes` (the tokenizer above; its docstring has the
    exact rule) finds at least one pipe has `set -o pipefail` as its first line, exactly,
    before any comment or command. A one-line `run:` with a pipe is therefore not allowed.
    """
    piped = [(job, step) for job, step in _run_steps() if _pipes(str(step["run"]))]
    assert len(piped) >= 10  # versions x3, uv sync, verify, unit, build, suite, smoke, scan
    missing = [
        f"{job}: {step['name']}"
        for job, step in piped
        if str(step["run"]).splitlines()[0] != "set -o pipefail"
    ]
    assert missing == []


def test_every_recorded_exit_status_is_the_steps_own() -> None:
    """TASK-025 test 3: a step that writes `… exit=${var}` to exit-codes.txt initialises
    `var=0`, sets it only with `|| var=$?`, and ends with `exit "${var}"` (one variable) or
    `exit $(( a || b ))` (all of its variables, none other)."""
    recording = [(j, s) for j, s in _run_steps() if "exit-codes.txt" in str(s["run"])]
    assert {(j, s["name"]) for j, s in recording} == {
        ("verify", "make verify"),
        ("verify", "Unit tests with JUnit"),
        ("integration", "Integration suite (owner procedure, step 2)"),
        ("smoke", "Smoke"),
        ("secret-scan", "gitleaks over every commit, with the repository config"),
    }
    for job, step in recording:
        script = str(step["run"])
        lines = [line.strip() for line in script.splitlines() if line.strip()]
        names = re.findall(r"exit=\$\{(\w+)\}", script)
        assert names and len(names) == len(set(names)), (job, step["name"])
        for name in names:
            assert f"{name}=0" in lines, (job, name)
            assert len(re.findall(rf"\|\| {name}=\$\?", script)) == 1, (job, name)
            assert len(re.findall(rf"\b{name}=", script)) == 2, (job, name)  # =0 and =$?
            [record] = [line for line in lines if f"exit=${{{name}}}" in line]
            assert record.endswith("| tee -a artifacts/exit-codes.txt"), (job, name)
        last = lines[-1]
        if len(names) == 1:
            assert last == f'exit "${{{names[0]}}}"', (job, last)
        else:
            match = re.fullmatch(r"exit \$\(\( (\w+(?: \|\| \w+)+) \)\)", last)
            assert match and match.group(1).split(" || ") == names, (job, last)


def test_no_step_uses_a_shell_other_than_bash() -> None:
    # TASK-025 test 4: no step or job overrides the default with another shell, and every
    # `run:` step resolves to bash (GitHub: `bash --noprofile --norc -eo pipefail {0}`).
    for job in JOBS:
        assert _job(job).get("defaults", {}).get("run", {}).get("shell", "bash") == "bash", job
        for step in _steps(job):
            assert step.get("shell", "bash") == "bash", (job, step.get("name"))
    unresolved = [
        f"{job}: {step['name']}"
        for job, step in _run_steps()
        if _effective_shell(job, step) != "bash"
    ]
    assert unresolved == []


def test_no_command_substitution_loses_its_status() -> None:
    """TASK-025: `echo "x=$(cmd)"` succeeds when `cmd` fails, so a failing `docker version`
    in a versions step would go unnoticed. Rule: outside comments, every `$(` (not the
    arithmetic `$((`) is on a line that is one plain assignment `name="…$(…)"` and nothing
    else; under `-e` the assignment fails the step when its last substitution fails."""
    assignment = re.compile(r'[A-Za-z_]\w*="[^"$]*\$\(.*\)"')
    offending = [
        f"{job}: {line.strip()}"
        for job, step in _run_steps()
        for line in str(step["run"]).splitlines()
        if not line.strip().startswith("#")
        and re.search(r"\$\((?!\()", line)
        and not assignment.fullmatch(line.strip())
    ]
    assert offending == []


def test_tolerated_failures_are_only_in_the_evidence_collection_and_say_so() -> None:
    # TASK-025: `|| true` only where intended (collecting evidence after a failure), with
    # a comment saying so; no step gains new tolerance.
    tolerant = [(job, s) for job, s in _run_steps() if "|| true" in str(s["run"])]
    assert [(job, s["name"]) for job, s in tolerant] == [
        ("integration", "Collect evidence and service logs")
    ]
    [(_, step)] = tolerant
    assert step["if"] == "always()"
    comments = [line for line in str(step["run"]).splitlines() if line.strip().startswith("#")]
    assert any("|| true" in line and "intentional" in line.lower() for line in comments)


# Behavioural tests: run a step's own script as GitHub would, with fake tools on PATH (no
# Docker, no network). Every path is under tmp_path; the argv is fixed.

FAKE_TOOLS = ("docker", "make", "uv", "python", "python3", "git", "jq", "bash")
SAFE = re.compile(r"[\w./=-]+")


def _write_fakes(bin_dir: Path, failing: dict[str, tuple[str, ...]]) -> None:
    """One bash script per tool: exit 1 when its arguments start with the failing prefix,
    else exit 0. `jq` drains its input and prints an image name."""
    bin_dir.mkdir()
    for tool in FAKE_TOOLS:
        lines = ["#!/bin/bash"]
        if tool == "jq":
            lines.append("cat > /dev/null")
        if tool in failing:
            prefix = failing[tool]
            assert all(SAFE.fullmatch(word) for word in prefix)
            pattern = f"' {' '.join(prefix)} '*" if prefix else "*"
            lines += [
                'case " $* " in',
                f"  {pattern}) echo 'fake {tool} failed'; exit 1 ;;",
                "esac",
            ]
        lines.append("echo postgres:17" if tool == "jq" else "exit 0")
        path = bin_dir / tool
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        path.chmod(0o755)


def _run_step(
    tmp_path: Path, job: str, name: str, shell: tuple[str, ...], failing: dict[str, tuple[str, ...]]
) -> tuple[int, list[str]]:
    script = str(_step(job, name)["run"])
    assert "${{" not in script  # the text GitHub runs is exactly this one
    step_file = tmp_path / "step.sh"
    step_file.write_text(script, encoding="utf-8")
    bin_dir = tmp_path / "bin"
    _write_fakes(bin_dir, failing)
    work = tmp_path / "work"
    (work / "artifacts").mkdir(parents=True)  # as the job's earlier steps leave it
    env = {
        "PATH": f"{bin_dir}{os.pathsep}/usr/bin{os.pathsep}/bin",
        "HOME": str(tmp_path),
        "GITHUB_SHA": "0" * 40,
        "GITHUB_REF": "refs/heads/synthetic",
        "GITHUB_RUN_ID": "1",
        "GITHUB_RUN_ATTEMPT": "1",
        "GITLEAKS_IMAGE": str(_workflow()["env"]["GITLEAKS_IMAGE"]),
    }
    done = subprocess.run(  # noqa: S603 - fixed bash argv, test-made paths under tmp_path
        [*shell, str(step_file)],
        cwd=work,
        env=env,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    codes = work / "artifacts" / "exit-codes.txt"
    recorded = codes.read_text(encoding="utf-8").splitlines() if codes.exists() else []
    return done.returncode, recorded


GITLEAKS_STEP = "gitleaks over every commit, with the repository config"
INTEGRATION_VERSIONS = "Record versions and the PostgreSQL image digest"

# (job, step, failing tool → argument prefix, exit-codes.txt lines when it fails)
FAILURES: list[tuple[str, str, dict[str, tuple[str, ...]], list[str]]] = [
    ("secret-scan", GITLEAKS_STEP, {"docker": ("run",)}, ["gitleaks exit=1"]),
    ("secret-scan", GITLEAKS_STEP, {"docker": ("image", "inspect")}, []),
    ("secret-scan", GITLEAKS_STEP, {"git": ("rev-list",)}, []),
    ("verify", "make verify", {"make": ("verify",)}, ["make verify exit=1"]),
    ("verify", "uv sync --frozen", {"uv": ("sync",)}, []),
    ("verify", "Record versions", {"uv": ("--version",)}, []),
    (
        "verify",
        "Unit tests with JUnit",
        {"uv": ("run", "pytest", "tests/unit")},
        ["pytest tests/unit exit=1", "pytest tests/regressions exit=0"],
    ),
    (
        "verify",
        "Unit tests with JUnit",
        {"uv": ("run", "pytest", "tests/regressions")},
        ["pytest tests/unit exit=0", "pytest tests/regressions exit=1"],
    ),
    ("integration", "Build (owner procedure, step 1)", {"docker": ("compose",)}, []),
    ("integration", INTEGRATION_VERSIONS, {"docker": ("version",)}, []),
    ("integration", INTEGRATION_VERSIONS, {"docker": ("compose", "config")}, []),
    ("integration", INTEGRATION_VERSIONS, {"jq": ()}, []),
    (
        "integration",
        "Integration suite (owner procedure, step 2)",
        {"docker": ("compose",)},
        ["integration exit=1"],
    ),
    ("smoke", "Record versions", {"docker": ("version",)}, []),
    ("smoke", "Smoke", {"python3": ("scripts/smoke",)}, ["smoke exit=1"]),
    ("browser", BROWSER_STEP, {"bash": ("scripts/console-browser",)}, []),
]
SHELLS = {"github": None, "without-the-default": GITHUB_DEFAULT}


def _shell(which: str, job: str, name: str) -> tuple[str, ...]:
    """`github`: what GitHub runs for this workflow as it stands (bash -e without a shell,
    bash --noprofile --norc -eo pipefail with `shell: bash`); `without-the-default`: what
    it would run if someone removed the default (the in-script `set -o pipefail`)."""
    if which == "without-the-default":
        return GITHUB_DEFAULT
    shell = _effective_shell(job, _step(job, name))
    assert shell in (None, "bash"), shell
    return GITHUB_DEFAULT if shell is None else GITHUB_BASH


def _failure_id(case: tuple[str, str, dict[str, tuple[str, ...]], list[str]]) -> str:
    job, name, failing, _ = case
    [(tool, prefix)] = failing.items()
    return f"{job}:{name}:{' '.join((tool, *prefix))}"


@pytest.mark.parametrize("which", SHELLS)
@pytest.mark.parametrize(
    ("job", "name", "failing", "recorded"), FAILURES, ids=[_failure_id(c) for c in FAILURES]
)
def test_a_failing_command_fails_its_step(
    tmp_path: Path,
    which: str,
    job: str,
    name: str,
    failing: dict[str, tuple[str, ...]],
    recorded: list[str],
) -> None:
    """TASK-025 behavioural regression: the step exits 1 and records `exit=1` (red before
    the fix: exit 0 with `exit=0` recorded, e.g. `gitleaks exit=0` as in CI run #10)."""
    returncode, lines = _run_step(tmp_path, job, name, _shell(which, job, name), failing)
    assert (returncode, lines) == (1, recorded)


@pytest.mark.parametrize("which", SHELLS)
@pytest.mark.parametrize(("job", "name"), sorted({(j, n) for j, n, _, _ in FAILURES}))
def test_the_same_step_passes_when_every_command_passes(
    tmp_path: Path, which: str, job: str, name: str
) -> None:
    # Positive control: the harness itself does not fail the step.
    returncode, lines = _run_step(tmp_path, job, name, _shell(which, job, name), {})
    assert returncode == 0
    assert all(line.endswith(" exit=0") for line in lines)
    assert len(lines) == len(re.findall(r"exit=\$\{", str(_step(job, name)["run"])))
