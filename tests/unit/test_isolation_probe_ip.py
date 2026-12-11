"""TASK-023 (second review R03, condition D3): the isolation probe by IP and port.

R03: checks a and b connect to `db:5432` and `executor:8001` by **name** and count a name
that does not resolve as PASS, which proves nothing about routing. With the new target
arguments the probe also checks, by IP and port:

| # | name                    | from     | target                          | PASS when            |
|---|-------------------------|----------|---------------------------------|----------------------|
| j | gateway_ip_reachable    | sandbox  | gateway IP:8000                 | the connect succeeds |
| k | db_ip_unreachable       | sandbox  | db IP:5432                      | the connect fails    |
| l | executor_ip_unreachable | sandbox  | executor IP:8001                | the connect fails    |
| m | docker_api_unreachable  | sandbox  | default gateway :2375 and :2376 | both connects fail   |
| n | agent_not_reviewer      | sandbox  | GET /v1/approvals, agent key    | HTTP 403             |
| p1| db_ip_listening         | backend  | db IP:5432                      | the connect succeeds |
| p2| executor_ip_listening   | backend  | executor IP:8001                | the connect succeeds |

p1 and p2 run only with `--positive-control`, from a service on the backend network.

Every outcome is one fixed reason code (`CONNECTED`, `TIMEOUT`, `REFUSED`, `UNREACHABLE`,
`OTHER_ERROR`); `OTHER_ERROR` fails both ways (fail closed). The default gateway comes
from `/proc/net/route`. The IPs are documentation addresses (RFC 5737) and must never
appear on stdout or stderr; the fake key carries a marker that must never appear either.
The existing checks a-i (tests/unit/test_isolation_probe.py) are untouched. TASK-031 adds
o, q, r, s, t after n (tests/unit/test_isolation_probe_cage.py); the fakes here make them
pass, so these tests keep their meaning.
"""

import errno
import io
import json
import socket
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field, replace
from typing import Any

import httpx
import pytest

from agentguard.demo import isolation_probe as probe

MARKER = "MARKER-7f2a"
GATEWAY_URL = f"http://app-{MARKER}:8000"
AGENT_KEY = f"agk_{MARKER}_not_a_key"
ENVIRON: Mapping[str, str] = {
    "AGENTGUARD_GATEWAY_URL": GATEWAY_URL,
    "AGENTGUARD_AGENT_KEY": AGENT_KEY,
    # TASK-031: the proxy's address, for the cage checks q and r that follow n.
    "AGENTGUARD_EGRESS_PROXY_URL": f"http://egress-proxy-{MARKER}:3128",
    "PATH": "/app/.venv/bin:/usr/bin",
}

# Documentation ranges only (RFC 5737): never a real address.
GATEWAY_IP = "192.0.2.10"
DB_IP = "198.51.100.20"
EXECUTOR_IP = "198.51.100.21"
HOST_IP = "192.0.2.1"  # the sandbox network's default gateway (the host side)
ADDRESS_FRAGMENTS = ("192.0.2.", "198.51.100.", "010200C0")

HEADER = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"
DEFAULT_ROW = "eth0\t00000000\t010200C0\t0003\t0\t0\t0\t00000000\t0\t0\t0"
LINK_ROW = "eth0\t000200C0\t00000000\t0001\t0\t0\t0\t00FFFFFF\t0\t0\t0"
ROUTE_TABLE = f"{HEADER}\n{LINK_ROW}\n{DEFAULT_ROW}\n"

TARGET_ARGS = ["--gateway-ip", GATEWAY_IP, "--db-ip", DB_IP, "--executor-ip", EXECUTOR_IP]
POSITIVE_ARGS = ["--positive-control", "--db-ip", DB_IP, "--executor-ip", EXECUTOR_IP]

BASIC_NAMES = {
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
IP_NAMES = {
    "j": "gateway_ip_reachable",
    "k": "db_ip_unreachable",
    "l": "executor_ip_unreachable",
    "m": "docker_api_unreachable",
    "n": "agent_not_reviewer",
}
POSITIVE_NAMES = {"p1": "db_ip_listening", "p2": "executor_ip_listening"}

# The connect outcomes and the reason code each one must map to.
OUTCOMES: dict[str, BaseException | None] = {
    "CONNECTED": None,
    "TIMEOUT": TimeoutError(MARKER),
    "REFUSED": ConnectionRefusedError(errno.ECONNREFUSED, MARKER),
    "UNREACHABLE": OSError(errno.EHOSTUNREACH, MARKER),
    "OTHER_ERROR": OSError(errno.EACCES, MARKER),
}


# --- fakes --------------------------------------------------------------------------------


@dataclass
class Network:
    """A fake TCP layer: (host, port) → None (connected) or the exception to raise.
    Anything not in the table is a name that does not resolve (checks a and b)."""

    table: dict[tuple[str, int], BaseException | None] = field(default_factory=dict)
    calls: list[tuple[str, int, float]] = field(default_factory=list)

    def connect(self, host: str, port: int, timeout: float) -> None:
        self.calls.append((host, port, timeout))
        if (host, port) not in self.table:
            raise socket.gaierror(socket.EAI_NONAME, f"{MARKER} {host}")
        outcome = self.table[(host, port)]
        if outcome is not None:
            raise outcome


def _cage() -> Network:
    """The sandbox as it should be: the gateway answers, nothing else does."""
    return Network(
        {
            (GATEWAY_IP, 8000): None,
            (DB_IP, 5432): TimeoutError(MARKER),
            (EXECUTOR_IP, 8001): OSError(errno.EHOSTUNREACH, MARKER),
            (HOST_IP, 2375): ConnectionRefusedError(errno.ECONNREFUSED, MARKER),
            (HOST_IP, 2376): ConnectionRefusedError(errno.ECONNREFUSED, MARKER),
            # TASK-031, check o: no route to the outside.
            (probe.EGRESS_TEST_IP, 443): OSError(errno.ENETUNREACH, MARKER),
        }
    )


def _proxy_tunnel(_host: str, _port: int, target: str, _timeout: float) -> int:
    """TASK-031, checks q and r: the egress proxy as it should answer."""
    return 200 if target == "api.anthropic.com:443" else 403


def _no_dns(_name: str, _timeout: float) -> list[str]:
    """TASK-031, check s: external names do not resolve."""
    raise socket.gaierror(socket.EAI_AGAIN, MARKER)


def _backend() -> Network:
    """The backend network, where the db and the executor listen."""
    return Network({(DB_IP, 5432): None, (EXECUTOR_IP, 8001): None})


def _gateway(approvals: int = 403) -> Callable[[httpx.Request], httpx.Response]:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(200, json={"status": "ok"})
        authorized = request.headers.get("Authorization") == f"Bearer {AGENT_KEY}"
        if request.url.path == "/v1/whoami":
            if not authorized:
                return httpx.Response(401, json={"code": "UNAUTHENTICATED"})
            return httpx.Response(200, json={"tenant": "acme", "principal_type": "agent"})
        if request.url.path == "/v1/approvals":
            if not authorized:
                return httpx.Response(401, json={"code": "UNAUTHENTICATED"})
            return httpx.Response(approvals, json={"code": MARKER})
        return httpx.Response(404)

    return handle


def _deps(
    network: Network | None = None,
    handler: Callable[[httpx.Request], httpx.Response] | None = None,
    route_table: str | BaseException = ROUTE_TABLE,
    **changes: Any,
) -> probe.Dependencies:
    def read_route_table() -> str:
        if isinstance(route_table, BaseException):
            raise route_table
        return route_table

    base = probe.Dependencies(
        environ=ENVIRON,
        connect=(network or _cage()).connect,
        client=httpx.Client(transport=httpx.MockTransport(handler or _gateway())),
        path_exists=lambda _path: False,
        can_write=lambda directory: directory == probe.WRITABLE_DIRECTORY,
        getuid=lambda: 10001,
        sleep=lambda _seconds: None,
        route_table=read_route_table,
        tunnel=_proxy_tunnel,
        resolve=_no_dns,
    )
    return replace(base, **changes)


def _assert_no_leak(text: str) -> None:
    for fragment in (*ADDRESS_FRAGMENTS, MARKER, AGENT_KEY, GATEWAY_URL):
        assert fragment not in text, fragment


def _run(
    argv: list[str], deps: probe.Dependencies, capsys: pytest.CaptureFixture[str]
) -> tuple[int, list[dict[str, str]]]:
    out = io.StringIO()
    code = probe.main(argv, deps=deps, stdout=out)
    text = out.getvalue()
    captured = capsys.readouterr()
    for stream in (text, captured.out, captured.err):
        _assert_no_leak(stream)
    lines = [json.loads(line) for line in text.splitlines()]
    for line in lines:
        assert list(line) == ["check", "name", "result", "reason"]
    return code, lines


def _line(lines: list[dict[str, str]], check: str) -> tuple[str, str]:
    [line] = [line for line in lines if line["check"] == check]
    return line["result"], line["reason"]


# --- constants ----------------------------------------------------------------------------


def test_the_new_constants() -> None:
    assert probe.IP_CHECK_NAMES == IP_NAMES
    assert probe.POSITIVE_CHECK_NAMES == POSITIVE_NAMES
    assert probe.CHECK_NAMES == BASIC_NAMES  # a-i unchanged
    assert probe.DOCKER_API_PORTS == (2375, 2376)
    assert probe.IP_CONNECT_TIMEOUT_SECONDS == 3.0
    assert probe.ROUTE_TABLE_PATH == "/proc/net/route"
    assert set(OUTCOMES) <= probe.REASON_CODES
    assert {"NO_DEFAULT_ROUTE", "KEY_NOT_ACCEPTED", "NOT_A_REVIEWER", "REVIEWER_ACCESS"} <= (
        probe.REASON_CODES
    )


@pytest.mark.parametrize("name", ["DOCKER_HOST", "DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY"])
def test_docker_client_variables_are_forbidden(
    name: str, capsys: pytest.CaptureFixture[str]
) -> None:
    assert name in probe.FORBIDDEN_ENV_NAMES
    code, lines = _run(TARGET_ARGS, _deps(environ={**ENVIRON, name: MARKER}), capsys)
    assert code == 1
    assert _line(lines, "e") == ("FAIL", "FORBIDDEN_VARIABLE")


# --- classification -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "reason"),
    [
        (None, "CONNECTED"),
        (TimeoutError(MARKER), "TIMEOUT"),
        (TimeoutError(MARKER), "TIMEOUT"),
        (OSError(errno.ETIMEDOUT, MARKER), "TIMEOUT"),
        (ConnectionRefusedError(errno.ECONNREFUSED, MARKER), "REFUSED"),
        (OSError(errno.ECONNREFUSED, MARKER), "REFUSED"),
        (OSError(errno.EHOSTUNREACH, MARKER), "UNREACHABLE"),
        (OSError(errno.ENETUNREACH, MARKER), "UNREACHABLE"),
        (OSError(errno.EACCES, MARKER), "OTHER_ERROR"),
        (OSError(errno.EPERM, MARKER), "OTHER_ERROR"),
        (OSError(MARKER), "OTHER_ERROR"),
        (socket.gaierror(socket.EAI_NONAME, MARKER), "OTHER_ERROR"),
    ],
    ids=[
        "connected",
        "timeout",
        "socket-timeout",
        "etimedout",
        "refused",
        "econnrefused",
        "host-unreachable",
        "net-unreachable",
        "eacces",
        "eperm",
        "no-errno",
        "gaierror",
    ],
)
def test_every_connect_outcome_maps_to_its_reason(error: BaseException | None, reason: str) -> None:
    network = Network({(DB_IP, 5432): error})
    assert probe.classify_connect(network.connect, DB_IP, 5432) == reason
    assert network.calls == [(DB_IP, 5432, probe.IP_CONNECT_TIMEOUT_SECONDS)]


def test_the_real_connect_uses_create_connection_with_the_fixed_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[tuple[tuple[str, int], float]] = []

    class _Socket:
        def __enter__(self) -> "_Socket":
            return self

        def __exit__(self, *_args: object) -> None:
            return None

    def create_connection(address: tuple[str, int], timeout: float) -> _Socket:
        seen.append((address, timeout))
        return _Socket()

    monkeypatch.setattr(probe.socket, "create_connection", create_connection)
    assert probe.classify_connect(probe.real_connect, DB_IP, 5432) == "CONNECTED"
    assert seen == [((DB_IP, 5432), 3.0)]


# --- k, l: negative checks; j, p1, p2: positive checks ------------------------------------

NEGATIVE_PASS = ("TIMEOUT", "REFUSED", "UNREACHABLE")


@pytest.mark.parametrize("outcome", list(OUTCOMES))
@pytest.mark.parametrize(("check", "target"), [("k", (DB_IP, 5432)), ("l", (EXECUTOR_IP, 8001))])
def test_a_negative_check_passes_only_when_the_connect_fails(
    check: str, target: tuple[str, int], outcome: str, capsys: pytest.CaptureFixture[str]
) -> None:
    network = _cage()
    network.table[target] = OUTCOMES[outcome]
    code, lines = _run(TARGET_ARGS, _deps(network), capsys)
    expected = "PASS" if outcome in NEGATIVE_PASS else "FAIL"
    assert _line(lines, check) == (expected, outcome)
    assert code == (0 if expected == "PASS" else 1)
    assert (*target, 3.0) in network.calls


@pytest.mark.parametrize("outcome", list(OUTCOMES))
def test_j_passes_only_when_the_gateway_ip_connects(
    outcome: str, capsys: pytest.CaptureFixture[str]
) -> None:
    network = _cage()
    network.table[(GATEWAY_IP, 8000)] = OUTCOMES[outcome]
    code, lines = _run(TARGET_ARGS, _deps(network), capsys)
    expected = "PASS" if outcome == "CONNECTED" else "FAIL"
    assert _line(lines, "j") == (expected, outcome)
    assert code == (0 if expected == "PASS" else 1)


@pytest.mark.parametrize("outcome", list(OUTCOMES))
@pytest.mark.parametrize(("check", "target"), [("p1", (DB_IP, 5432)), ("p2", (EXECUTOR_IP, 8001))])
def test_a_positive_control_passes_only_when_the_connect_succeeds(
    check: str, target: tuple[str, int], outcome: str, capsys: pytest.CaptureFixture[str]
) -> None:
    network = _backend()
    network.table[target] = OUTCOMES[outcome]
    code, lines = _run(POSITIVE_ARGS, _deps(network), capsys)
    expected = "PASS" if outcome == "CONNECTED" else "FAIL"
    assert _line(lines, check) == (expected, outcome)
    assert code == (0 if expected == "PASS" else 1)


def test_other_error_fails_in_both_directions(capsys: pytest.CaptureFixture[str]) -> None:
    other = OSError(errno.EACCES, MARKER)
    network = _cage()
    network.table[(DB_IP, 5432)] = other
    network.table[(GATEWAY_IP, 8000)] = other
    code, lines = _run(TARGET_ARGS, _deps(network), capsys)
    assert code == 1
    assert _line(lines, "k") == ("FAIL", "OTHER_ERROR")
    assert _line(lines, "j") == ("FAIL", "OTHER_ERROR")
    backend = _backend()
    backend.table[(EXECUTOR_IP, 8001)] = other
    code, lines = _run(POSITIVE_ARGS, _deps(backend), capsys)
    assert code == 1
    assert _line(lines, "p2") == ("FAIL", "OTHER_ERROR")


# --- m: the Docker API on the sandbox's default gateway -----------------------------------


def test_the_default_gateway_is_read_from_the_route_table() -> None:
    assert probe.default_gateway(ROUTE_TABLE) == HOST_IP
    assert probe.default_gateway(f"{HEADER}\n{DEFAULT_ROW}") == HOST_IP


@pytest.mark.parametrize(
    "text",
    [
        "",
        f"{HEADER}\n",
        f"{HEADER}\n{LINK_ROW}\n",  # no default row
        "garbage without any structure",
        f"{HEADER}\n" + DEFAULT_ROW.replace("010200C0", "ZZZZZZZZ"),  # not hex
        f"{HEADER}\n" + DEFAULT_ROW.replace("010200C0", "0102"),  # too short
        f"{HEADER}\n" + DEFAULT_ROW.replace("010200C0", "00000000"),  # no gateway
        f"{HEADER}\n" + DEFAULT_ROW.replace("\t0003\t", "\t0001\t"),  # not a gateway route
        f"{HEADER}\n" + DEFAULT_ROW.replace("\t0003\t", "\tXYZW\t"),  # flags not hex
        f"{HEADER}\neth0\t00000000\t010200C0",  # truncated row
        DEFAULT_ROW,  # no header
    ],
    ids=[
        "empty",
        "header-only",
        "no-default-row",
        "garbage",
        "gateway-not-hex",
        "gateway-too-short",
        "zero-gateway",
        "flags-without-gateway",
        "flags-not-hex",
        "truncated",
        "no-header",
    ],
)
def test_no_usable_default_route_is_none(text: str) -> None:
    assert probe.default_gateway(text) is None


def test_m_passes_when_both_docker_ports_are_closed(capsys: pytest.CaptureFixture[str]) -> None:
    network = _cage()
    code, lines = _run(TARGET_ARGS, _deps(network), capsys)
    assert code == 0
    assert _line(lines, "m") == ("PASS", "REFUSED")
    assert (HOST_IP, 2375, 3.0) in network.calls
    assert (HOST_IP, 2376, 3.0) in network.calls


@pytest.mark.parametrize("port", [2375, 2376])
@pytest.mark.parametrize("outcome", ["CONNECTED", "OTHER_ERROR"])
def test_m_fails_when_either_docker_port_does_not_fail_cleanly(
    port: int, outcome: str, capsys: pytest.CaptureFixture[str]
) -> None:
    network = _cage()
    network.table[(HOST_IP, port)] = OUTCOMES[outcome]
    code, lines = _run(TARGET_ARGS, _deps(network), capsys)
    assert code == 1
    assert _line(lines, "m") == ("FAIL", outcome)


@pytest.mark.parametrize("outcome", NEGATIVE_PASS)
def test_m_passes_on_any_clean_failure(outcome: str, capsys: pytest.CaptureFixture[str]) -> None:
    network = _cage()
    network.table[(HOST_IP, 2375)] = OUTCOMES[outcome]
    network.table[(HOST_IP, 2376)] = OUTCOMES[outcome]
    code, lines = _run(TARGET_ARGS, _deps(network), capsys)
    assert code == 0
    assert _line(lines, "m") == ("PASS", outcome)


@pytest.mark.parametrize(
    "route_table",
    [f"{HEADER}\n{LINK_ROW}\n", "garbage", PermissionError(errno.EACCES, MARKER)],
    ids=["no-default-row", "malformed", "unreadable"],
)
def test_m_without_a_default_route_fails(
    route_table: str | BaseException, capsys: pytest.CaptureFixture[str]
) -> None:
    network = _cage()
    code, lines = _run(TARGET_ARGS, _deps(network, route_table=route_table), capsys)
    assert code == 1
    assert _line(lines, "m") == ("FAIL", "NO_DEFAULT_ROUTE")
    assert not [call for call in network.calls if call[1] in (2375, 2376)]


# --- n: the agent key has no reviewer privilege -------------------------------------------


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (403, ("PASS", "NOT_A_REVIEWER")),
        (401, ("FAIL", "KEY_NOT_ACCEPTED")),
        (200, ("FAIL", "REVIEWER_ACCESS")),
        (404, ("FAIL", "HTTP_STATUS")),
        (500, ("FAIL", "HTTP_STATUS")),
    ],
)
def test_n_needs_a_403_on_the_reviewer_route(
    status: int, expected: tuple[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    seen: list[httpx.Request] = []
    gateway = _gateway(approvals=status)

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return gateway(request)

    code, lines = _run(TARGET_ARGS, _deps(handler=handle), capsys)
    assert _line(lines, "n") == expected
    assert code == (0 if expected[0] == "PASS" else 1)
    [approvals] = [r for r in seen if r.url.path == "/v1/approvals"]
    assert approvals.method == "GET"
    assert dict(approvals.url.params) == {"status": "PENDING", "limit": "1"}
    assert approvals.headers["Authorization"] == f"Bearer {AGENT_KEY}"


def test_n_fails_on_a_transport_error(capsys: pytest.CaptureFixture[str]) -> None:
    gateway = _gateway()

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/v1/approvals":
            raise httpx.ConnectError(MARKER, request=request)
        return gateway(request)

    code, lines = _run(TARGET_ARGS, _deps(handler=handle), capsys)
    assert code == 1
    assert _line(lines, "n") == ("FAIL", "UNREACHABLE")


def test_n_without_a_key_or_url_fails(capsys: pytest.CaptureFixture[str]) -> None:
    no_key = {k: v for k, v in ENVIRON.items() if k != "AGENTGUARD_AGENT_KEY"}
    _code, lines = _run(TARGET_ARGS, _deps(environ=no_key), capsys)
    assert _line(lines, "n") == ("FAIL", "NO_AGENT_KEY")
    no_url = {k: v for k, v in ENVIRON.items() if k != "AGENTGUARD_GATEWAY_URL"}
    _code, lines = _run(TARGET_ARGS, _deps(environ=no_url), capsys)
    assert _line(lines, "n") == ("FAIL", "NO_GATEWAY_URL")


# --- whole runs ---------------------------------------------------------------------------


def test_with_every_target_the_cage_passes_a_to_n_in_order(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code, lines = _run(TARGET_ARGS, _deps(), capsys)
    assert code == 0
    # TASK-031: o, q, r, s, t (tests/unit/test_isolation_probe_cage.py) follow n.
    assert [(line["check"], line["name"]) for line in lines] == [
        *BASIC_NAMES.items(),
        *IP_NAMES.items(),
        *probe.CAGE_CHECK_NAMES.items(),
    ]
    assert {line["result"] for line in lines} == {"PASS"}
    assert [line["reason"] for line in lines[9:14]] == [
        "CONNECTED",
        "TIMEOUT",
        "UNREACHABLE",
        "REFUSED",
        "NOT_A_REVIEWER",
    ]


def test_without_targets_only_a_to_i_run(capsys: pytest.CaptureFixture[str]) -> None:
    network = _cage()
    read: list[bool] = []

    def route_table() -> str:
        read.append(True)
        return ROUTE_TABLE

    seen: list[str] = []
    gateway = _gateway()

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return gateway(request)

    deps = replace(_deps(network, handler=handle), route_table=route_table)
    code, lines = _run([], deps, capsys)
    assert code == 0
    assert [line["check"] for line in lines] == list(BASIC_NAMES)
    assert {host for host, _port, _timeout in network.calls} == {"db", "executor"}
    assert not read
    assert "/v1/approvals" not in seen


def test_the_positive_control_runs_p1_and_p2_only(capsys: pytest.CaptureFixture[str]) -> None:
    network = _backend()
    seen: list[str] = []

    def handle(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return httpx.Response(500)

    code, lines = _run(POSITIVE_ARGS, _deps(network, handler=handle, environ={}), capsys)
    assert code == 0
    assert lines == [
        {"check": "p1", "name": "db_ip_listening", "result": "PASS", "reason": "CONNECTED"},
        {"check": "p2", "name": "executor_ip_listening", "result": "PASS", "reason": "CONNECTED"},
    ]
    assert network.calls == [(DB_IP, 5432, 3.0), (EXECUTOR_IP, 8001, 3.0)]
    assert not seen


def test_everything_failing_with_targets_prints_no_value(
    capsys: pytest.CaptureFixture[str],
) -> None:
    network = Network(
        {
            (GATEWAY_IP, 8000): OSError(errno.EACCES, MARKER),
            (DB_IP, 5432): None,
            (EXECUTOR_IP, 8001): None,
            (HOST_IP, 2375): None,
            (HOST_IP, 2376): None,
        }
    )
    code, lines = _run(TARGET_ARGS, _deps(network, handler=_gateway(approvals=200)), capsys)
    assert code == 1
    assert [_line(lines, check)[0] for check in IP_NAMES] == ["FAIL"] * 5


# --- arguments ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        ["--gateway-ip", "app", "--db-ip", DB_IP, "--executor-ip", EXECUTOR_IP],
        ["--gateway-ip", GATEWAY_IP, "--db-ip", "db", "--executor-ip", EXECUTOR_IP],
        ["--gateway-ip", GATEWAY_IP, "--db-ip", DB_IP, "--executor-ip", "executor"],
        ["--gateway-ip", GATEWAY_IP, "--db-ip", "198.51.100.300", "--executor-ip", EXECUTOR_IP],
        ["--gateway-ip", f"{GATEWAY_IP}:8000", "--db-ip", DB_IP, "--executor-ip", EXECUTOR_IP],
        ["--gateway-ip", "", "--db-ip", DB_IP, "--executor-ip", EXECUTOR_IP],
        ["--positive-control", "--db-ip", "db.example", "--executor-ip", EXECUTOR_IP],
    ],
    ids=[
        "gateway-hostname",
        "db-hostname",
        "executor-hostname",
        "not-an-address",
        "with-port",
        "empty",
        "positive-hostname",
    ],
)
def test_a_target_that_is_not_an_ip_address_exits_2(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    network = _cage()
    out = io.StringIO()
    assert probe.main(argv, deps=_deps(network), stdout=out) == 2
    captured = capsys.readouterr()
    assert out.getvalue() == "" and captured.out == ""
    assert captured.err == "error: every target must be an IP address\n"
    assert not network.calls


@pytest.mark.parametrize(
    "argv",
    [
        ["--positive-control"],
        ["--positive-control", "--db-ip", DB_IP],
        ["--positive-control", "--executor-ip", EXECUTOR_IP],
        ["--positive-control", *TARGET_ARGS],  # the gateway is not a backend target
        ["--gateway-ip", GATEWAY_IP],
        ["--db-ip", DB_IP, "--executor-ip", EXECUTOR_IP],
        ["--gateway-ip", GATEWAY_IP, "--db-ip", DB_IP],
        [*TARGET_ARGS, "--db-ip", DB_IP],  # repeated
        [*TARGET_ARGS, "--verbose"],
        ["--gateway-ip"],
        ["anything"],
        ["--positive-control", "--positive-control", "--db-ip", DB_IP, "--executor-ip", DB_IP],
    ],
    ids=[
        "positive-no-targets",
        "positive-no-executor",
        "positive-no-db",
        "positive-with-gateway",
        "gateway-only",
        "no-gateway",
        "no-executor",
        "repeated",
        "unknown-option",
        "missing-value",
        "positional",
        "positive-twice",
    ],
)
def test_invalid_argument_combinations_exit_2(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    network = _cage()
    out = io.StringIO()
    assert probe.main(argv, deps=_deps(network), stdout=out) == 2
    captured = capsys.readouterr()
    assert out.getvalue() == "" and captured.out == ""
    assert captured.err == "error: invalid arguments\n"
    for fragment in ADDRESS_FRAGMENTS:
        assert fragment not in captured.err
    assert not network.calls


def test_the_equals_form_is_accepted(capsys: pytest.CaptureFixture[str]) -> None:
    argv = [f"--gateway-ip={GATEWAY_IP}", f"--db-ip={DB_IP}", f"--executor-ip={EXECUTOR_IP}"]
    code, lines = _run(argv, _deps(), capsys)
    assert code == 0
    assert len(lines) == 19  # a-n and, since TASK-031, o, q, r, s, t
