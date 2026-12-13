"""`summary.json`, what a browser run leaves next to its screenshots (docs/BROWSER_TESTS.md).

It holds counts, versions, the recorded fact about the second port and the accessibility
findings, those that fail the run apart from the others. It holds no cookie value and no token.
"""

import json
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Final

FILE_NAME: Final = "summary.json"
BLOCKING_IMPACTS: Final = frozenset({"serious", "critical"})


@dataclass(frozen=True)
class Counts:
    run: int
    passed: int
    failed: int
    skipped: int


def count(
    passed: Iterable[str], failed: Iterable[str], errors: Iterable[str], skipped: Iterable[str]
) -> Counts:
    """Counts by test id. A test whose setup or teardown failed is failed, even if its body
    passed: the CSP listener reports in the teardown."""
    bad = {*failed, *errors}
    good = set(passed) - bad
    skips = set(skipped) - bad - good
    return Counts(len(good | bad | skips), len(good), len(bad), len(skips))


def axe_findings(
    violations: Iterable[Mapping[str, Any]], page: str, view: str
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    """axe's violations as (blocking, advisory). Serious and critical ones block; anything
    else, an unknown impact included, is listed."""
    blocking: list[dict[str, object]] = []
    advisory: list[dict[str, object]] = []
    for violation in violations:
        finding: dict[str, object] = {
            "page": page,
            "view": view,
            "rule": violation["id"],
            "impact": violation["impact"],
            "help": violation["help"],
            "targets": [str(node["target"]) for node in violation["nodes"]],
        }
        (blocking if violation["impact"] in BLOCKING_IMPACTS else advisory).append(finding)
    return blocking, advisory


def describe(findings: Iterable[Mapping[str, object]]) -> str:
    """The findings as an assertion message: what, how bad, where."""
    return "".join(
        "\n{rule} ({impact}) on {page} [{view}]: {help}: {targets}".format_map(finding)
        for finding in findings
    )


@dataclass
class Summary:
    browser: str | None = None  # "<name> <version>"
    axe_core: str | None = None
    accessibility_blocking: list[dict[str, object]] = field(default_factory=list)
    accessibility_advisory: list[dict[str, object]] = field(default_factory=list)
    screenshots: list[str] = field(default_factory=list)
    _second_port: list[bool] = field(default_factory=list)
    _second_port_real: list[bool] = field(default_factory=list)

    def record_second_port(self, received: bool) -> None:
        self._second_port.append(received)

    def record_second_port_real(self, received: bool) -> None:
        self._second_port_real.append(received)

    @property
    def second_port_receives_real_session_cookie(self) -> bool | None:
        """The same fact with the cookie of a session that was signed in (TASK-042)."""
        return any(self._second_port_real) if self._second_port_real else None

    @property
    def second_port_receives_session_cookie(self) -> bool | None:
        """The recorded fact: True if the cookie reached the second port in any run of the
        test, None if the test did not get that far."""
        return any(self._second_port) if self._second_port else None

    def document(self, counts: Counts) -> dict[str, object]:
        return {
            "tests": {
                "run": counts.run,
                "passed": counts.passed,
                "failed": counts.failed,
                "skipped": counts.skipped,
            },
            "browser": self.browser,
            "chromium_sandbox": False,  # accepted for this test container only (TASK-040)
            "second_port_receives_session_cookie": self.second_port_receives_session_cookie,
            "second_port_receives_real_session_cookie": (
                self.second_port_receives_real_session_cookie
            ),
            "axe_core": self.axe_core,
            "accessibility_blocking": self.accessibility_blocking,
            "accessibility_advisory": self.accessibility_advisory,
            "screenshots": sorted(self.screenshots),
        }

    def write(self, folder: Path, counts: Counts) -> None:
        text = json.dumps(self.document(counts), indent=2, ensure_ascii=False)
        (folder / FILE_NAME).write_text(text + "\n", encoding="utf-8")
