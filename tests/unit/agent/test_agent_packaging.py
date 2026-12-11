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


def test_the_lock_pins_the_sdk_with_hashes() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    [package] = [p for p in lock["package"] if p["name"] == "anthropic"]
    assert package["version"] == "2.20.0"
    artifacts = [package.get("sdist", {}), *package.get("wheels", [])]
    hashes = [a["hash"] for a in artifacts if "hash" in a]
    assert hashes and all(h.startswith("sha256:") for h in hashes)
