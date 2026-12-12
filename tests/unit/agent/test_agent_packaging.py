"""TASK-030 §2.1: the `anthropic` SDK is reachable only through the `agent` dependency
group, and the gateway/executor runtime image can never install it.

- `pyproject.toml`: the group `agent` pins the SDK exactly (`==`); `dev` includes it
  (`{include-group = "agent"}`), so `uv sync --frozen` (CI `verify`, `make verify`, the
  Dockerfile test stage) installs it; `default-groups` is not changed; the project's own
  dependencies have neither the SDK nor its HTTP library.
- `Dockerfile`: every `uv sync` of the **runtime** stage excludes the dev group
  (`--no-dev` or `--no-default-groups`) and names no group; so `agent`, reachable only
  through `dev`, is never installed there. A positive control shows the checker catches
  the lines that would install it.
- `uv.lock` pins the SDK version with hashes.
"""

import itertools
import re
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
SDK_PIN = "anthropic==2.20.0"


def _pyproject() -> dict[str, object]:
    return tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))


def stages(dockerfile: str) -> dict[str, list[str]]:
    """Instruction lines per named stage (continuation lines joined)."""
    joined = re.sub(r"\\\n\s*", " ", dockerfile)
    current: str | None = None
    result: dict[str, list[str]] = {}
    for raw in joined.splitlines():
        line = raw.strip()
        match = re.fullmatch(r"FROM\s+\S+\s+AS\s+(\S+)", line, flags=re.IGNORECASE)
        if match:
            current = match.group(1)
            result[current] = []
        elif current is not None and line and not line.startswith("#"):
            result[current].append(line)
    return result


def uv_sync_lines(lines: list[str]) -> list[str]:
    return [line for line in lines if re.match(r"RUN\s+.*\buv\s+sync\b", line)]


def installs_agent_group(sync_line: str) -> bool:
    """True if this `uv sync` could install the `agent` group (directly or through
    `dev`, the default group that includes it)."""
    tokens = sync_line.split()
    if any(
        t in ("--all-groups", "--group", "--only-group") or t.startswith("--group=") for t in tokens
    ):
        return True
    if any(t.startswith("--only-group=") for t in tokens):
        return True
    return "--no-dev" not in tokens and "--no-default-groups" not in tokens


def test_the_agent_group_pins_the_sdk_exactly() -> None:
    groups = _pyproject()["dependency-groups"]
    assert isinstance(groups, dict)
    assert groups["agent"] == [SDK_PIN]
    assert {"include-group": "agent"} in groups["dev"]


def test_the_project_dependencies_and_default_groups_are_unchanged() -> None:
    document = _pyproject()
    project = document["project"]
    assert isinstance(project, dict)
    dependencies = " ".join(project["dependencies"])
    assert "anthropic" not in dependencies and "httpx2" not in dependencies
    tool = document.get("tool", {})
    assert isinstance(tool, dict)
    uv = tool.get("uv", {})
    assert isinstance(uv, dict)
    assert "default-groups" not in uv  # uv's default: ["dev"] only


def test_the_runtime_stage_cannot_install_the_agent_group() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    by_stage = stages(dockerfile)
    runtime = uv_sync_lines(by_stage["runtime"])
    assert len(runtime) == 2  # the dependencies, then the project
    for line in runtime:
        assert not installs_agent_group(line), line
    # The test stage installs dev, hence the agent group: its tests import the SDK.
    assert any(installs_agent_group(line) for line in uv_sync_lines(by_stage["test"]))


@pytest.mark.parametrize(
    "line",
    [
        "RUN uv sync --frozen",
        "RUN uv sync --frozen --no-install-project",
        "RUN uv sync --frozen --no-dev --group agent",
        "RUN uv sync --frozen --no-dev --group=agent",
        "RUN uv sync --frozen --no-dev --all-groups",
        "RUN uv sync --frozen --no-dev --only-group agent",
    ],
)
def test_positive_control_the_checker_catches_an_installing_line(line: str) -> None:
    assert installs_agent_group(line)
    sample = f"FROM base AS runtime\n{line}\nFROM base AS test\nRUN uv sync --frozen\n"
    assert uv_sync_lines(stages(sample)["runtime"]) == [line]


# --- the agent image (TASK-031 §3.1) -------------------------------------------------------


def installs_dev_group(sync_line: str) -> bool:
    """True if this `uv sync` could install the `dev` group (pytest, ruff, mypy)."""
    tokens = sync_line.split()
    if "--all-groups" in tokens or "--group=dev" in tokens or "--only-group=dev" in tokens:
        return True
    pairs = itertools.pairwise(tokens)
    if any(a in ("--group", "--only-group") and b == "dev" for a, b in pairs):
        return True
    return "--no-dev" not in tokens and "--no-default-groups" not in tokens


def names_agent_group(sync_line: str) -> bool:
    """True if this `uv sync` names the `agent` group explicitly (`--group agent`)."""
    tokens = sync_line.split()
    pairs = itertools.pairwise(tokens)
    return "--group=agent" in tokens or any(a == "--group" and b == "agent" for a, b in pairs)


def stage_bases(dockerfile: str) -> dict[str, str]:
    """{stage: the image or stage it is built FROM}."""
    found = re.findall(r"^FROM\s+(\S+)\s+AS\s+(\S+)\s*$", dockerfile, flags=re.M | re.I)
    return {stage: base for base, stage in found}


def _dockerfile() -> str:
    return (ROOT / "Dockerfile").read_text(encoding="utf-8")


def test_the_agent_stage_installs_the_agent_group_and_not_dev() -> None:
    agent = uv_sync_lines(stages(_dockerfile())["agent"])
    assert agent == [
        "RUN uv sync --frozen --no-dev --group agent --no-install-project",
        "RUN uv sync --frozen --no-dev --group agent --no-editable",
    ]
    for line in agent:
        assert names_agent_group(line), line
        assert installs_agent_group(line), line
        assert not installs_dev_group(line), line


def test_the_agent_stage_is_built_like_the_runtime() -> None:
    dockerfile = _dockerfile()
    bases = stage_bases(dockerfile)
    assert bases["agent"] == bases["runtime"] == "base"  # the same pinned base
    lines = stages(dockerfile)["agent"]
    assert "COPY src ./src" in lines
    assert "COPY examples/agent ./examples/agent" in lines
    assert 'ENV PYTHONPATH="/app/examples/agent"' in lines
    assert "USER app" in lines  # uid 10001 (base stage)
    assert lines[-1] == 'CMD ["python", "-m", "agentguard_agent"]'
    assert lines.index("USER app") > max(i for i, s in enumerate(lines) if s.startswith("RUN "))
    for line in lines:  # no shell tools or packages added
        assert not re.search(r"\b(apt|apt-get|apk|pip|curl|wget)\b", line), line
    assert "EXPOSE" not in " ".join(lines)
    assert re.search(r"useradd --system --uid 10001", dockerfile)


def test_the_runtime_and_test_stages_are_unchanged() -> None:
    by_stage = stages(_dockerfile())
    assert by_stage["runtime"] == [
        "RUN uv sync --frozen --no-dev --no-install-project",
        "COPY src ./src",
        "COPY alembic.ini ./",
        "COPY migrations ./migrations",
        "COPY LICENSE NOTICE ./",  # TASK-033 build fix: pyproject.toml `license-files`
        "RUN uv sync --frozen --no-dev --no-editable",
        "USER app",
        "EXPOSE 8000",
        'CMD ["python", "-m", "agentguard.serve", "gateway", "--host", "0.0.0.0", "--port", '
        '"8000"]',
    ]
    assert uv_sync_lines(by_stage["test"]) == [
        "RUN uv sync --frozen --no-install-project",
        "RUN uv sync --frozen",
    ]
    assert "COPY examples ./examples" in by_stage["test"]


@pytest.mark.parametrize(
    "line",
    [
        "RUN uv sync --frozen --group agent",
        "RUN uv sync --frozen --no-dev --all-groups",
        "RUN uv sync --frozen --no-dev --group agent --group dev",
        "RUN uv sync --frozen --no-dev --group=dev",
        "RUN uv sync --frozen --no-dev --only-group dev",
        "RUN uv sync --frozen",
    ],
)
def test_positive_control_a_line_that_installs_dev_is_caught(line: str) -> None:
    assert installs_dev_group(line)


@pytest.mark.parametrize(
    "line",
    ["RUN uv sync --frozen --no-dev", "RUN uv sync --frozen --no-dev --group agentx"],
)
def test_positive_control_a_line_without_the_agent_group_is_caught(line: str) -> None:
    assert not names_agent_group(line)


def test_negative_control_the_expected_agent_lines_pass() -> None:
    for line in (
        "RUN uv sync --frozen --no-dev --group agent --no-install-project",
        "RUN uv sync --frozen --no-dev --group=agent",
    ):
        assert names_agent_group(line) and not installs_dev_group(line)


def test_the_lock_pins_the_sdk_with_hashes() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    [package] = [p for p in lock["package"] if p["name"] == "anthropic"]
    assert package["version"] == "2.20.0"
    artifacts = [package.get("sdist", {}), *package.get("wheels", [])]
    hashes = [a["hash"] for a in artifacts if "hash" in a]
    assert hashes and all(h.startswith("sha256:") for h in hashes)
