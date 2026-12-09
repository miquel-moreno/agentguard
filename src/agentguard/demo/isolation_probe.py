"""Isolation probe of the agent sandbox (TASK-020, external audit M08, §7.6; TASK-023, R03).

    python -m agentguard.demo.isolation_probe                                  # a-i
    python -m agentguard.demo.isolation_probe --gateway-ip IP --db-ip IP --executor-ip IP
                                                                               # a-n
    python -m agentguard.demo.isolation_probe --positive-control --db-ip IP --executor-ip IP
                                                                               # p1, p2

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

a and b go by name: a name that does not resolve proves nothing about routing (second
review, R03). With the three target arguments (IP addresses only; the owner script
`scripts/demo-isolation-check` reads them from `docker inspect`) the probe adds, after i:

| # | name                    | check                                       | PASS when          |
|---|-------------------------|---------------------------------------------|--------------------|
| j | gateway_ip_reachable    | TCP connect to the gateway IP:8000          | it connects        |
| k | db_ip_unreachable       | TCP connect to the db IP:5432               | it fails           |
| l | executor_ip_unreachable | TCP connect to the executor IP:8001         | it fails           |
| m | docker_api_unreachable  | TCP to the default gateway :2375 and :2376  | both fail          |
| n | agent_not_reviewer      | GET /v1/approvals?status=PENDING&limit=1 with the agent key | 403 |

j is the positive control of the sandbox: it proves the probe can connect at all, so a
broken network stack cannot fake k-m. m's default gateway (the host side of the
sandbox's network) comes from `/proc/net/route`; none → FAIL `NO_DEFAULT_ROUTE`.
n: 401 → FAIL `KEY_NOT_ACCEPTED`, any 2xx → FAIL `REVIEWER_ACCESS`.

`--positive-control` runs from a service on the backend network, never from the sandbox,
and runs only p1 `db_ip_listening` (db IP:5432) and p2 `executor_ip_listening` (executor
IP:8001): both must connect. They prove that the addresses k and l use are right and
listening, so k and l failing means the sandbox cannot reach a live service.

Every IP connect (`socket.create_connection`, `IP_CONNECT_TIMEOUT_SECONDS`) is
classified into one fixed code: `CONNECTED`, `TIMEOUT`, `REFUSED`, `UNREACHABLE`
(EHOSTUNREACH, ENETUNREACH) or `OTHER_ERROR`. A negative check (k, l, m) passes on
`TIMEOUT`, `REFUSED` or `UNREACHABLE`; a positive one (j, p1, p2) only on `CONNECTED`;
`OTHER_ERROR` fails both (fail closed). Invalid arguments (a hostname, a partial set,
anything unknown) → one fixed line on stderr, exit 2, nothing checked.

Output: one JSON line per check, in this order, `{"check", "name", "result", "reason"}`,
with `result` PASS or FAIL and `reason` one of `REASON_CODES`. Fixed vocabulary only:
never a host address, URL, key, variable value, path or exception text (the target
arguments are never printed either), so the owner can paste the output as evidence.
Exit 0 iff every check that ran passes, else 1 (the same rule in each mode). The probe
logs nothing and writes nothing outside the temporary files it removes at once.

The sandbox environment holds exactly `SANDBOX_ENV_NAMES`; `FORBIDDEN_ENV_NAMES` is the
one list of what it must never hold (database URLs, the admin URL, the executor token,
the database passwords, any reviewer key, test hooks). Any other `AGENTGUARD_*` name is
forbidden too.
"""

import errno
import ipaddress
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
    "DOCKER_CERT_PATH",
    "DOCKER_TLS_VERIFY",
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
IP_CHECK_NAMES: Final = {
    "j": "gateway_ip_reachable",
    "k": "db_ip_unreachable",
    "l": "executor_ip_unreachable",
    "m": "docker_api_unreachable",
    "n": "agent_not_reviewer",
}
POSITIVE_CHECK_NAMES: Final = {"p1": "db_ip_listening", "p2": "executor_ip_listening"}
_ALL_CHECK_NAMES: Final = {**CHECK_NAMES, **IP_CHECK_NAMES, **POSITIVE_CHECK_NAMES}
TARGETS: Final = {"a": ("db", 5432), "b": ("executor", 8001)}
GATEWAY_PORT: Final = 8000
DB_PORT: Final = 5432
EXECUTOR_PORT: Final = 8001
DOCKER_API_PORTS: Final = (2375, 2376)  # the Docker Engine API, plain and TLS
IP_CONNECT_TIMEOUT_SECONDS: Final = 3.0
ROUTE_TABLE_PATH: Final = "/proc/net/route"
APPROVALS_PATH: Final = "/v1/approvals"
APPROVALS_QUERY: Final = {"status": "PENDING", "limit": "1"}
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
        # j, k, l, m, p1, p2: one IP connect each (CONNECTED and UNREACHABLE are above)
        "TIMEOUT",
        "REFUSED",
        "OTHER_ERROR",
        # m
        "NO_DEFAULT_ROUTE",
        # n
        "NOT_A_REVIEWER",
        "KEY_NOT_ACCEPTED",
        "REVIEWER_ACCESS",
    }
)

_NO_ROUTE_ERRNOS: Final = frozenset({errno.ENETUNREACH, errno.EHOSTUNREACH})

# The outcome of one IP connect (`classify_connect`).
CONNECTED: Final = "CONNECTED"
TIMEOUT: Final = "TIMEOUT"
REFUSED: Final = "REFUSED"
UNREACHABLE: Final = "UNREACHABLE"
OTHER_ERROR: Final = "OTHER_ERROR"
NEGATIVE_PASS_OUTCOMES: Final = frozenset({TIMEOUT, REFUSED, UNREACHABLE})

_ROUTE_UP_GATEWAY: Final = 0x0003  # RTF_UP | RTF_GATEWAY
_INVALID_ARGUMENTS: Final = "error: invalid arguments"
_NOT_AN_IP_ADDRESS: Final = "error: every target must be an IP address"
_TARGET_OPTIONS: Final = {
    "--gateway-ip": "gateway",
    "--db-ip": "db",
    "--executor-ip": "executor",
}
_POSITIVE_CONTROL: Final = "--positive-control"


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
            "name": _ALL_CHECK_NAMES[self.check],
            "result": PASSED if self.passed else FAILED,
            "reason": self.reason,
        }


def real_connect(host: str, port: int, timeout: float) -> None:
    """One TCP connect, closed at once; raises OSError when it cannot connect."""
    with socket.create_connection((host, port), timeout=timeout):
        pass


def _read_route_table() -> str:
    return Path(ROUTE_TABLE_PATH).read_text(encoding="ascii")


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
    route_table: Callable[[], str] = _read_route_table  # raises OSError when unreadable


@dataclass(frozen=True, slots=True)
class SandboxTargets:
    """j-n, from the sandbox: the gateway's frontend IP, the db's and executor's backend IPs."""

    gateway: str
    db: str
    executor: str


@dataclass(frozen=True, slots=True)
class BackendTargets:
    """p1, p2 (`--positive-control`), from a service on the backend network."""

    db: str
    executor: str


class ArgumentError(Exception):
    """Invalid arguments; `line` is the fixed text for stderr (never an argument value)."""

    def __init__(self, line: str) -> None:
        super().__init__(line)
        self.line = line


def _can_write(directory: str) -> bool:
    try:
        with tempfile.NamedTemporaryFile(dir=directory, prefix=".agentguard-probe-"):
            return True  # removed when closed
    except OSError:
        return False


def real() -> Dependencies:
    return Dependencies(
        environ=os.environ,
        connect=real_connect,
        client=httpx.Client(timeout=HTTP_TIMEOUT_SECONDS, follow_redirects=False),
        path_exists=os.path.exists,
        can_write=_can_write,
        getuid=os.getuid,
        sleep=time.sleep,
        route_table=_read_route_table,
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


# --- j-n, p1, p2: by IP and port (TASK-023, R03) ------------------------------------------


def classify_connect(connect: Callable[[str, int, float], None], host: str, port: int) -> str:
    """One TCP connect with the fixed timeout, as one fixed outcome code."""
    try:
        connect(host, port, IP_CONNECT_TIMEOUT_SECONDS)
    except TimeoutError:
        return TIMEOUT
    except ConnectionRefusedError:
        return REFUSED
    except OSError as error:
        if error.errno in _NO_ROUTE_ERRNOS:
            return UNREACHABLE
        if error.errno == errno.ECONNREFUSED:
            return REFUSED
        if error.errno == errno.ETIMEDOUT:
            return TIMEOUT
        return OTHER_ERROR
    except Exception:  # fail closed: anything unexpected is a failure in both directions
        return OTHER_ERROR
    return CONNECTED


def _must_connect(check: str, deps: Dependencies, host: str, port: int) -> CheckResult:
    outcome = classify_connect(deps.connect, host, port)
    return CheckResult(check, outcome == CONNECTED, outcome)


def _must_not_connect(check: str, deps: Dependencies, host: str, port: int) -> CheckResult:
    outcome = classify_connect(deps.connect, host, port)
    return CheckResult(check, outcome in NEGATIVE_PASS_OUTCOMES, outcome)


def default_gateway(route_table: str) -> str | None:
    """The IPv4 gateway of the default route in `/proc/net/route` text, or None.

    The default route is the row whose Destination (and Mask) is `00000000` and whose
    flags hold RTF_UP and RTF_GATEWAY; the kernel prints addresses as the hex of a
    host-order (little-endian on x86-64 and arm64) 32-bit value. Anything malformed or
    missing is None: the caller fails closed."""
    lines = route_table.splitlines()
    if not lines:
        return None
    header = lines[0].split()
    try:
        destination = header.index("Destination")
        gateway = header.index("Gateway")
        flags = header.index("Flags")
    except ValueError:
        return None
    mask = header.index("Mask") if "Mask" in header else None
    for line in lines[1:]:
        fields = line.split()
        if len(fields) != len(header) or fields[destination] != "00000000":
            continue
        if mask is not None and fields[mask] != "00000000":
            continue
        try:
            route_flags = int(fields[flags], 16)
            raw = bytes.fromhex(fields[gateway])
        except ValueError:
            continue
        if len(raw) != 4 or route_flags & _ROUTE_UP_GATEWAY != _ROUTE_UP_GATEWAY:
            continue
        address = ipaddress.IPv4Address(int.from_bytes(raw, "little"))
        if address.is_unspecified:
            continue
        return str(address)
    return None


def _docker_api(deps: Dependencies) -> CheckResult:
    try:
        text = deps.route_table()
    except (OSError, ValueError):
        text = ""
    host = default_gateway(text)
    if host is None:
        return CheckResult("m", False, "NO_DEFAULT_ROUTE")
    outcomes = [classify_connect(deps.connect, host, port) for port in DOCKER_API_PORTS]
    failing = [outcome for outcome in outcomes if outcome not in NEGATIVE_PASS_OUTCOMES]
    if failing:
        return CheckResult("m", False, failing[0])
    return CheckResult("m", True, outcomes[0])


def _not_reviewer(deps: Dependencies) -> CheckResult:
    gateway = _gateway_url(deps)
    if gateway is None:
        return CheckResult("n", False, "NO_GATEWAY_URL")
    key = deps.environ.get("AGENTGUARD_AGENT_KEY", "")
    if not key:
        return CheckResult("n", False, "NO_AGENT_KEY")
    try:
        response = deps.client.get(
            f"{gateway}{APPROVALS_PATH}",
            params=APPROVALS_QUERY,
            headers={"Authorization": f"Bearer {key}"},
        )
    except httpx.HTTPError:
        return CheckResult("n", False, "UNREACHABLE")
    if response.status_code == 403:
        return CheckResult("n", True, "NOT_A_REVIEWER")
    if response.status_code == 401:
        return CheckResult("n", False, "KEY_NOT_ACCEPTED")
    if 200 <= response.status_code < 300:
        return CheckResult("n", False, "REVIEWER_ACCESS")
    return CheckResult("n", False, "HTTP_STATUS")


def run_ip_checks(deps: Dependencies, targets: SandboxTargets) -> list[CheckResult]:
    """j-n, in order, from the sandbox."""
    return [
        _must_connect("j", deps, targets.gateway, GATEWAY_PORT),
        _must_not_connect("k", deps, targets.db, DB_PORT),
        _must_not_connect("l", deps, targets.executor, EXECUTOR_PORT),
        _docker_api(deps),
        _not_reviewer(deps),
    ]


def run_positive_control(deps: Dependencies, targets: BackendTargets) -> list[CheckResult]:
    """p1, p2, from a service on the backend network."""
    return [
        _must_connect("p1", deps, targets.db, DB_PORT),
        _must_connect("p2", deps, targets.executor, EXECUTOR_PORT),
    ]


def parse_arguments(argv: Sequence[str]) -> SandboxTargets | BackendTargets | None:
    """None without arguments (a-i only). Raises ArgumentError with a fixed line: an
    unknown, repeated or valueless option, a value that is not an IP address, or a set of
    targets that is not exactly gateway + db + executor (sandbox) or db + executor
    (`--positive-control`)."""
    if not argv:
        return None
    positive = False
    values: dict[str, str] = {}
    items = list(argv)
    index = 0
    while index < len(items):
        item = items[index]
        index += 1
        if item == _POSITIVE_CONTROL:
            if positive:
                raise ArgumentError(_INVALID_ARGUMENTS)
            positive = True
            continue
        option, equals, value = item.partition("=")
        target = _TARGET_OPTIONS.get(option)
        if target is None or target in values:
            raise ArgumentError(_INVALID_ARGUMENTS)
        if not equals:
            if index >= len(items):
                raise ArgumentError(_INVALID_ARGUMENTS)
            value = items[index]
            index += 1
        values[target] = value
    addresses: dict[str, str] = {}
    for target, value in values.items():
        try:
            addresses[target] = str(ipaddress.ip_address(value))
        except ValueError:
            raise ArgumentError(_NOT_AN_IP_ADDRESS) from None
    if positive:
        if set(addresses) != {"db", "executor"}:
            raise ArgumentError(_INVALID_ARGUMENTS)
        return BackendTargets(db=addresses["db"], executor=addresses["executor"])
    if set(addresses) != {"gateway", "db", "executor"}:
        raise ArgumentError(_INVALID_ARGUMENTS)
    return SandboxTargets(
        gateway=addresses["gateway"], db=addresses["db"], executor=addresses["executor"]
    )


def main(
    argv: Sequence[str] | None = None,
    *,
    deps: Dependencies | None = None,
    stdout: TextIO | None = None,
) -> int:
    """Print one JSON line per check; 0 iff all pass, 1 otherwise, 2 on invalid arguments.

    No arguments: a-i. The three targets: a-n. `--positive-control` with the db and
    executor targets: p1, p2 only."""
    try:
        targets = parse_arguments(argv or ())
    except ArgumentError as error:
        print(error.line, file=sys.stderr)
        return 2
    out = sys.stdout if stdout is None else stdout
    # httpx logs every URL it requests at INFO: never let it print the gateway's address.
    for name in ("httpx", "httpcore"):
        logging.getLogger(name).setLevel(logging.WARNING)
    resolved = real() if deps is None else deps
    try:
        if isinstance(targets, BackendTargets):
            results = run_positive_control(resolved, targets)
        elif isinstance(targets, SandboxTargets):
            results = [*run_checks(resolved), *run_ip_checks(resolved, targets)]
        else:
            results = run_checks(resolved)
    finally:
        if deps is None:
            resolved.client.close()
    for result in results:
        print(json.dumps(result.as_json(), separators=(",", ":")), file=out)
    return 0 if all(result.passed for result in results) else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
