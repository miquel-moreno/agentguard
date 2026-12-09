"""Isolation probe of the agent sandbox (TASK-020, external audit M08, §7.6).

    python -m agentguard.demo.isolation_probe

The command of the `agent-sandbox` service in compose.demo.yaml (profile `demo`), until
Phase 4 replaces it with the agent. It runs inside the sandbox and checks the cage:

| # | name                 | check                              | PASS when                 |
|---|----------------------|------------------------------------|---------------------------|
| a | db_unreachable       | TCP connect to db:5432             | it fails: no DNS or route |
| b | executor_unreachable | TCP connect to executor:8001       | it fails: no DNS or route |
| c | gateway_health       | GET {AGENTGUARD_GATEWAY_URL}/healthz | 200                     |
| d | agent_identity       | GET /v1/whoami with the agent key  | 200, principal type agent |
| e | environment          | variable names                     | none forbidden            |
| f | docker_socket        | /var/run/docker.sock, /run/docker.sock | absent                |
| g | non_root             | process uid                        | not 0                     |
| h | app_read_only        | write to /app and the package dir  | every write fails         |
| i | tmp_writable         | write to /tmp                      | succeeds                  |

A target that resolves but refuses the connection is a FAIL: the sandbox can reach that
host. A timeout counts as no route.

Output: one JSON line per check, in this order, `{"check", "name", "result", "reason"}`,
with `result` PASS or FAIL and `reason` one of `REASON_CODES`. Fixed vocabulary only:
never a host address, URL, key, variable value, path or exception text, so the owner can
paste the output as evidence. Exit 0 iff every check passes, else 1. The probe logs
nothing and writes nothing outside the temporary files it removes at once.

The sandbox environment holds exactly `SANDBOX_ENV_NAMES`; `FORBIDDEN_ENV_NAMES` is the
one list of what it must never hold (database URLs, the admin URL, the executor token,
the database passwords, any reviewer key, test hooks). Any other `AGENTGUARD_*` name is
forbidden too.
"""

import errno
import json
import logging
import os
import socket
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, TextIO

import httpx

SANDBOX_ENV_NAMES: Final = ("AGENTGUARD_GATEWAY_URL", "AGENTGUARD_AGENT_KEY")
FORBIDDEN_ENV_NAMES: Final = (
    "AGENTGUARD_DATABASE_URL",
    "AGENTGUARD_ADMIN_DATABASE_URL",
    "AGENTGUARD_EXECUTOR_TOKEN",
    "AGENTGUARD_EXECUTOR_URL",
    "AGENTGUARD_GATEWAY_DB_PASSWORD",
    "AGENTGUARD_EXECUTOR_DB_PASSWORD",
    "AGENTGUARD_REVIEWER_KEY",
    "AGENTGUARD_TEST_HOOKS",
    "POSTGRES_USER",
    "POSTGRES_PASSWORD",
    "POSTGRES_DB",
    "PGPASSWORD",
    "PGPASSFILE",
    "DATABASE_URL",
    "DOCKER_HOST",
)

CHECK_NAMES: Final = {
    "a": "db_unreachable",
    "b": "executor_unreachable",
    "c": "gateway_health",
    "d": "agent_identity",
    "e": "environment",
    "f": "docker_socket",
    "g": "non_root",
    "h": "app_read_only",
    "i": "tmp_writable",
}
TARGETS: Final = {"a": ("db", 5432), "b": ("executor", 8001)}
DOCKER_SOCKETS: Final = ("/var/run/docker.sock", "/run/docker.sock")
APP_DIRECTORY: Final = "/app"
WRITABLE_DIRECTORY: Final = "/tmp"  # noqa: S108 - the tmpfs the check must find writable
CONNECT_TIMEOUT_SECONDS: Final = 2.0
HTTP_TIMEOUT_SECONDS: Final = 5.0
HEALTH_ATTEMPTS: Final = 10  # the gateway may still be starting
HEALTH_RETRY_SECONDS: Final = 1.0

PASSED: Final = "PASS"
FAILED: Final = "FAIL"
REASON_CODES: Final = frozenset(
    {
        # a, b
        "NAME_NOT_RESOLVED",
        "NO_ROUTE",
        "TIMED_OUT",
        "CONNECTED",
        "CONNECTION_REFUSED",
        "UNEXPECTED_ERROR",
        # c, d
        "HEALTHY",
        "AGENT_PRINCIPAL",
        "NOT_AN_AGENT",
        "HTTP_STATUS",
        "INVALID_RESPONSE",
        "UNREACHABLE",
        "NO_GATEWAY_URL",
        "NO_AGENT_KEY",
        # e
        "NO_FORBIDDEN_VARIABLES",
        "FORBIDDEN_VARIABLE",
        # f
        "ABSENT",
        "PRESENT",
        # g
        "NON_ROOT",
        "ROOT",
        # h, i
        "NOT_WRITABLE",
        "WRITABLE",
    }
)

_NO_ROUTE_ERRNOS: Final = frozenset({errno.ENETUNREACH, errno.EHOSTUNREACH})


def read_only_directories() -> tuple[str, ...]:
    """/app (the image's working directory) and the installed package's directory."""
    package = str(Path(__file__).resolve().parents[1])
    return (APP_DIRECTORY, package) if package != APP_DIRECTORY else (APP_DIRECTORY,)


@dataclass(frozen=True, slots=True)
class CheckResult:
    check: str
    passed: bool
    reason: str

    def as_json(self) -> dict[str, str]:
        return {
            "check": self.check,
            "name": CHECK_NAMES[self.check],
            "result": PASSED if self.passed else FAILED,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class Dependencies:
    """Everything the probe touches; the defaults are the real ones (`real()`)."""

    environ: Mapping[str, str]
    connect: Callable[[str, int, float], None]  # raises OSError when it cannot connect
    client: httpx.Client
    path_exists: Callable[[str], bool]
    can_write: Callable[[str], bool]
    getuid: Callable[[], int]
    sleep: Callable[[float], None]


def _connect(host: str, port: int, timeout: float) -> None:
    with socket.create_connection((host, port), timeout=timeout):
        pass


def _can_write(directory: str) -> bool:
    try:
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".agentguard-probe-"):
            return True  # removed when closed
    except OSError:
        return False


def real() -> Dependencies:
    return Dependencies(
        environ=os.environ,
        connect=_connect,
        client=httpx.Client(timeout=HTTP_TIMEOUT_SECONDS, follow_redirects=False),
        path_exists=os.path.exists,
        can_write=_can_write,
        getuid=os.getuid,
        sleep=time.sleep,
    )


# --- checks -------------------------------------------------------------------------------


def _unreachable(check: str, deps: Dependencies) -> CheckResult:
    host, port = TARGETS[check]
    try:
        deps.connect(host, port, CONNECT_TIMEOUT_SECONDS)
    except socket.gaierror:
        return CheckResult(check, True, "NAME_NOT_RESOLVED")
    except TimeoutError:
        return CheckResult(check, True, "TIMED_OUT")
    except ConnectionRefusedError:
        return CheckResult(check, False, "CONNECTION_REFUSED")
    except OSError as error:
        if error.errno in _NO_ROUTE_ERRNOS:
            return CheckResult(check, True, "NO_ROUTE")
        return CheckResult(check, False, "UNEXPECTED_ERROR")
    return CheckResult(check, False, "CONNECTED")


def _gateway_url(deps: Dependencies) -> str | None:
    url = deps.environ.get("AGENTGUARD_GATEWAY_URL", "").rstrip("/")
    return url or None


def _health(deps: Dependencies) -> CheckResult:
    gateway = _gateway_url(deps)
    if gateway is None:
        return CheckResult("c", False, "NO_GATEWAY_URL")
    reason = "UNREACHABLE"
    for attempt in range(HEALTH_ATTEMPTS):
        if attempt:
            deps.sleep(HEALTH_RETRY_SECONDS)
        try:
            response = deps.client.get(f"{gateway}/healthz")
        except httpx.HTTPError:
            reason = "UNREACHABLE"
            continue
        if response.status_code == 200:
            return CheckResult("c", True, "HEALTHY")
        reason = "HTTP_STATUS"
    return CheckResult("c", False, reason)


def _identity(deps: Dependencies) -> CheckResult:
    gateway = _gateway_url(deps)
    if gateway is None:
        return CheckResult("d", False, "NO_GATEWAY_URL")
    key = deps.environ.get("AGENTGUARD_AGENT_KEY", "")
    if not key:
        return CheckResult("d", False, "NO_AGENT_KEY")
    try:
        response = deps.client.get(
            f"{gateway}/v1/whoami", headers={"Authorization": f"Bearer {key}"}
        )
    except httpx.HTTPError:
        return CheckResult("d", False, "UNREACHABLE")
    if response.status_code != 200:
        return CheckResult("d", False, "HTTP_STATUS")
    try:
        body = response.json()
    except ValueError:
        return CheckResult("d", False, "INVALID_RESPONSE")
    if not isinstance(body, dict):
        return CheckResult("d", False, "INVALID_RESPONSE")
    if body.get("principal_type") != "agent":
        return CheckResult("d", False, "NOT_AN_AGENT")
    return CheckResult("d", True, "AGENT_PRINCIPAL")


def _environment(deps: Dependencies) -> CheckResult:
    names = set(deps.environ)
    forbidden = names & set(FORBIDDEN_ENV_NAMES) or {
        name for name in names if name.startswith("AGENTGUARD_") and name not in SANDBOX_ENV_NAMES
    }
    if forbidden:
        return CheckResult("e", False, "FORBIDDEN_VARIABLE")
    return CheckResult("e", True, "NO_FORBIDDEN_VARIABLES")


def _docker_socket(deps: Dependencies) -> CheckResult:
    if any(deps.path_exists(path) for path in DOCKER_SOCKETS):
        return CheckResult("f", False, "PRESENT")
    return CheckResult("f", True, "ABSENT")


def _non_root(deps: Dependencies) -> CheckResult:
    if deps.getuid() == 0:
        return CheckResult("g", False, "ROOT")
    return CheckResult("g", True, "NON_ROOT")


def _read_only(deps: Dependencies) -> CheckResult:
    if any(deps.can_write(directory) for directory in read_only_directories()):
        return CheckResult("h", False, "WRITABLE")
    return CheckResult("h", True, "NOT_WRITABLE")


def _tmp_writable(deps: Dependencies) -> CheckResult:
    if deps.can_write(WRITABLE_DIRECTORY):
        return CheckResult("i", True, "WRITABLE")
    return CheckResult("i", False, "NOT_WRITABLE")


def run_checks(deps: Dependencies) -> list[CheckResult]:
    """Every check, in order a-i."""
    return [
        _unreachable("a", deps),
        _unreachable("b", deps),
        _health(deps),
        _identity(deps),
        _environment(deps),
        _docker_socket(deps),
        _non_root(deps),
        _read_only(deps),
        _tmp_writable(deps),
    ]


def main(
    argv: Sequence[str] | None = None,
    *,
    deps: Dependencies | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Print one JSON line per check; 0 iff all pass. Takes no arguments."""
    if argv:
        print("error: the isolation probe takes no arguments", file=sys.stderr)
        return 2
    out = sys.stdout if stdout is None else stdout
    # httpx logs every URL it requests at INFO: never let it print the gateway's address.
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
    resolved = real() if deps is None else deps
    try:
        results = run_checks(resolved)
    finally:
        if deps is None:
            resolved.client.close()
    for result in results:
        print(json.dumps(result.as_json(), separators=(",", ":")), file=out)
    return 0 if all(result.passed for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
