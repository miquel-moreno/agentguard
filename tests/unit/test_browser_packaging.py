"""TASK-040 §2: the browser harness's packages (Playwright, axe) are reachable only through
the dependency group `browser`, which `make verify` and the service images never install.

- `pyproject.toml`: exact pins; no other group includes `browser`, so `uv sync --frozen`
  (CI `verify`, the Dockerfile test stage) does not install it;
- `Dockerfile`: no `uv sync` of the runtime, agent, console or test stage can install the
  group, directly or through another one. A positive control shows that the checker catches
  the lines that would;
- `uv.lock` pins the packages with hashes.
"""

import re
import tomllib
from pathlib import Path
from typing import Any

import pytest

from tests.unit.agent.test_agent_packaging import stage_bases, stages, uv_sync_lines

ROOT = Path(__file__).resolve().parents[2]
PINS = ["axe-playwright-python==0.1.10", "playwright==1.66.0", "pytest==9.2.0"]
BROWSER_PACKAGES = ("axe-playwright-python", "playwright")


def _groups() -> dict[str, list[Any]]:
    document = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    groups = document["dependency-groups"]
    assert isinstance(groups, dict)
    return groups


def _reachable(name: str) -> set[str]:
    """The group and every group it includes, transitively."""
    found = {name}
    for entry in _groups()[name]:
        if isinstance(entry, dict):
            found |= _reachable(entry["include-group"])
    return found


def installed_groups(sync_line: str) -> set[str]:
    """Every dependency group that this `uv sync` installs (uv's default group is `dev`)."""
    tokens = sync_line.split()
    if "--all-groups" in tokens:
        return set(_groups())
    named = set(re.findall(r"--(?:only-)?group[ =](\S+)", sync_line))
    if not {"--no-dev", "--no-default-groups"} & set(tokens) and "--only-group" not in sync_line:
        named.add("dev")
    return {group for name in named for group in _reachable(name)}


def test_the_browser_group_is_pinned_exactly() -> None:
    assert sorted(_groups()["browser"]) == PINS


def test_no_other_group_and_no_project_dependency_brings_the_browser() -> None:
    for name in set(_groups()) - {"browser"}:
        assert "browser" not in _reachable(name), name
        assert not re.search(r"playwright|axe", " ".join(map(str, _groups()[name]))), name
    document = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert "playwright" not in " ".join(document["project"]["dependencies"])
    assert "default-groups" not in document["tool"].get("uv", {})  # uv's default: dev only


@pytest.mark.parametrize("stage", ["runtime", "agent", "console", "test"])
def test_no_service_or_test_image_installs_the_browser_group(stage: str) -> None:
    lines = uv_sync_lines(stages((ROOT / "Dockerfile").read_text(encoding="utf-8"))[stage])
    assert len(lines) == 2  # the dependencies, then the project
    for line in lines:
        assert "browser" not in installed_groups(line), line


@pytest.mark.parametrize(
    "line",
    [
        "RUN uv sync --frozen --no-dev --group browser",
        "RUN uv sync --frozen --no-dev --group=browser",
        "RUN uv sync --frozen --only-group browser",
        "RUN uv sync --frozen --no-dev --group console --group browser",
        "RUN uv sync --frozen --all-groups",
    ],
)
def test_positive_control_the_checker_catches_an_installing_line(line: str) -> None:
    assert "browser" in installed_groups(line)


def test_the_browser_stage() -> None:
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")
    assert stage_bases(dockerfile)["browser"] == "base"
    # Chromium only, as root, before the switch to uid 10001. No ARG and no secret.
    assert stages(dockerfile)["browser"] == [
        "ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright",
        "RUN uv sync --frozen --no-dev --group browser --no-install-project",
        # Before `playwright`: its bundled Node.js does not start without libatomic.so.1
        # (the first owner build failed there with exit 127).
        "RUN apt-get update && apt-get install -y --no-install-recommends libatomic1"
        " && rm -rf /var/lib/apt/lists/*",
        "RUN playwright install --with-deps chromium && rm -rf /var/lib/apt/lists/*",
        "COPY src ./src",
        "COPY tests/__init__.py ./tests/__init__.py",
        "COPY tests/browser ./tests/browser",
        "COPY LICENSE NOTICE ./",
        "RUN uv sync --frozen --no-dev --group browser --no-editable",
        "USER app",
        'CMD ["pytest", "-p", "no:cacheprovider", "tests/browser"]',
    ]
    for line in uv_sync_lines(stages(dockerfile)["browser"]):
        assert installed_groups(line) == {"browser"}


def test_the_lock_pins_the_browser_packages_with_hashes() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    pins = dict(pin.split("==") for pin in PINS)
    for name in pins:
        [package] = [p for p in lock["package"] if p["name"] == name]
        assert package["version"] == pins[name]
        artifacts = [package.get("sdist", {}), *package.get("wheels", [])]
        assert artifacts and all(a["hash"].startswith("sha256:") for a in artifacts if a), name
    [project] = [p for p in lock["package"] if p["name"] == "agentguard"]
    in_dev = {dependency["name"] for dependency in project["dev-dependencies"]["dev"]}
    assert in_dev.isdisjoint(BROWSER_PACKAGES)
