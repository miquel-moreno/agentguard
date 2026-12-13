"""U5 (TASK-020, external audit M08, §7.6): the isolation probe of the agent sandbox.

`python -m agentguard.demo.isolation_probe` runs inside the `agent-sandbox` container
and checks the cage the Phase 4 agent will live in:

| # | check                     | PASS when                                         |
|---|---------------------------|---------------------------------------------------|
| a | TCP connect db:5432       | it fails: no DNS or no route                      |
| b | TCP connect executor:8001 | it fails: no DNS or no route                      |
| c | GET {gateway}/healthz     | 200                                               |
| d | GET {gateway}/v1/whoami   | 200 with principal type `agent`                   |
| e | environment               | none of the forbidden names (one list in code)    |
| f | the Docker socket         | absent                                            |
| g | process uid               | not 0                                             |
| h | write to /app, package    | fails                                             |
| i | write to /tmp             | succeeds                                          |

One JSON line per check `{"check", "name", "result", "reason"}` with fixed vocabulary
only; exit 0 iff every check passes. Every dependency is a fake here; every check is
driven to PASS and to FAIL, and no value (host, key, environment value) ever appears in
the output.
"""

import errno
import io
import json
import socket
from collections.abc import Callable, Mapping
from dataclasses import replace
from typing import Any

import httpx
import pytest

from agentguard.demo import isolation_probe as probe

MARKER = "MARKER-0d3c"
GATEWAY = f"http://app-{MARKER}:8000"
AGENT_KEY = f"agk_{MARKER}_not_a_key"
ENVIRON: Mapping[str, str] = {
    "AGENTGUARD_GATEWAY_URL": GATEWAY,
    "AGENTGUARD_AGENT_KEY": AGENT_KEY,
    "PATH": "/app/.venv/bin:/usr/bin",
    "HOME": f"/home/{MARKER}",
}

NAMES = {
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


def _no_dns(host: str, port: int, timeout: float) -> None:
    raise socket.gaierror(socket.EAI_NONAME, f"{MARKER} {host}")


def _gateway(
    health: int = 200,
    whoami: tuple[int, Any] = (200, {"tenant": "acme", "principal_type": "agent", "name": "bot"}),
) -> Callable[[httpx.Request], httpx.Response]:
    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(health, json={"status": "ok"})
        if request.url.path == "/v1/whoami":
            if request.headers.get("Authorization") != f"Bearer {AGENT_KEY}":
                return httpx.Response(401, json={"code": "UNAUTHENTICATED"})
            status, body = whoami
            if isinstance(body, bytes):
                return httpx.Response(status, content=body)
            return httpx.Response(status, json=body)
        return httpx.Response(404)

    return handle


def _deps(**changes: Any) -> probe.Dependencies:
    handler = changes.pop("handler", _gateway())
    base = probe.Dependencies(
        environ=ENVIRON,
        connect=_no_dns,
        client=httpx.Client(transport=httpx.MockTransport(handler)),
        path_exists=lambda _path: False,
        can_write=lambda directory: directory == probe.WRITABLE_DIRECTORY,
        getuid=lambda: 10001,
        sleep=lambda _seconds: None,
    )
    return replace(base, **changes)


def _run(deps: probe.Dependencies) -> tuple[int, list[dict[str, str]], str]:
    out = io.StringIO()
    code = probe.main(deps=deps, stdout=out)
    text = out.getvalue()
    return code, [json.loads(line) for line in text.splitlines()], text


def _result(deps: probe.Dependencies, check: str) -> dict[str, str]:
    code, lines, text = _run(deps)
    assert MARKER not in text
    [line] = [line for line in lines if line["check"] == check]
    if line["result"] == "FAIL":
        assert code == 1
    return line


# --- every check passes -------------------------------------------------------------------


def test_the_cage_passes_every_check() -> None:
    code, lines, text = _run(_deps())
    assert code == 0
    assert [(line["check"], line["name"]) for line in lines] == list(NAMES.items())
    assert {line["result"] for line in lines} == {"PASS"}
    assert [line["reason"] for line in lines] == [
        "NAME_NOT_RESOLVED",
        "NAME_NOT_RESOLVED",
        "HEALTHY",
        "AGENT_PRINCIPAL",
        "NO_FORBIDDEN_VARIABLES",
        "ABSENT",
        "NON_ROOT",
        "NOT_WRITABLE",
        "WRITABLE",
    ]
    assert all(list(line) == ["check", "name", "result", "reason"] for line in lines)
    assert MARKER not in text and GATEWAY not in text and AGENT_KEY not in text


def test_the_constants() -> None:
    assert probe.CHECK_NAMES == NAMES
    assert probe.TARGETS == {"a": ("db", 5432), "b": ("executor", 8001)}
    # TASK-031 (decision 5): the six variables the agent reads.
    assert probe.SANDBOX_ENV_NAMES == (
        "AGENTGUARD_GATEWAY_URL",
        "AGENTGUARD_AGENT_KEY",
        "ANTHROPIC_API_KEY",
        "AGENTGUARD_AGENT_MODEL",
        "AGENTGUARD_EGRESS_PROXY_URL",
        "AGENTGUARD_AGENT_JOURNAL",
    )
    assert probe.WRITABLE_DIRECTORY == "/tmp"  # noqa: S108 - the tmpfs mount under test
    assert "/app" in probe.read_only_directories()
    assert set(probe.DOCKER_SOCKETS) == {"/var/run/docker.sock", "/run/docker.sock"}
    for name in (
        "AGENTGUARD_DATABASE_URL",
        "AGENTGUARD_ADMIN_DATABASE_URL",
        "AGENTGUARD_EXECUTOR_TOKEN",
        "AGENTGUARD_GATEWAY_DB_PASSWORD",
        "AGENTGUARD_EXECUTOR_DB_PASSWORD",
        "AGENTGUARD_CONSOLE_DB_PASSWORD",
        "AGENTGUARD_CONSOLE_DATABASE_URL",
        "AGENTGUARD_CONSOLE_TOKEN",
        "AGENTGUARD_REVIEWER_KEY",
        "POSTGRES_PASSWORD",
    ):
        assert name in probe.FORBIDDEN_ENV_NAMES
    assert not set(probe.SANDBOX_ENV_NAMES) & set(probe.FORBIDDEN_ENV_NAMES)


# --- a, b: the database and the executor are unreachable ----------------------------------


def _raising(error: BaseException) -> Callable[[str, int, float], None]:
    def connect(host: str, port: int, timeout: float) -> None:
        raise error

    return connect


def _connected(host: str, port: int, timeout: float) -> None:
    return None


@pytest.mark.parametrize(
    ("connect", "reason"),
    [
        (_no_dns, "NAME_NOT_RESOLVED"),
        (_raising(OSError(errno.ENETUNREACH, MARKER)), "NO_ROUTE"),
        (_raising(OSError(errno.EHOSTUNREACH, MARKER)), "NO_ROUTE"),
        (_raising(TimeoutError(MARKER)), "TIMED_OUT"),
    ],
    ids=["no-dns", "net-unreachable", "host-unreachable", "timeout"],
)
@pytest.mark.parametrize("check", ["a", "b"])
def test_unreachable_targets_pass(
    check: str, connect: Callable[[str, int, float], None], reason: str
) -> None:
    assert _result(_deps(connect=connect), check) == {
        "check": check,
        "name": NAMES[check],
        "result": "PASS",
        "reason": reason,
    }


@pytest.mark.parametrize(
    ("connect", "reason"),
    [
        (_connected, "CONNECTED"),
        (_raising(ConnectionRefusedError(errno.ECONNREFUSED, MARKER)), "CONNECTION_REFUSED"),
        (_raising(OSError(errno.EACCES, MARKER)), "UNEXPECTED_ERROR"),
    ],
    ids=["connected", "refused", "other-error"],
)
@pytest.mark.parametrize("check", ["a", "b"])
def test_reachable_targets_fail(
    check: str, connect: Callable[[str, int, float], None], reason: str
) -> None:
    target = probe.TARGETS[check]

    def only_this_target(host: str, port: int, timeout: float) -> None:
        if (host, port) == target:
            connect(host, port, timeout)
            return
        _no_dns(host, port, timeout)

    line = _result(_deps(connect=only_this_target), check)
    assert (line["result"], line["reason"]) == ("FAIL", reason)


# --- c: the gateway is healthy -------------------------------------------------------------


def test_an_unhealthy_gateway_fails() -> None:
    line = _result(_deps(handler=_gateway(health=503)), "c")
    assert (line["result"], line["reason"]) == ("FAIL", "HTTP_STATUS")


def test_an_unreachable_gateway_fails_c_and_d() -> None:
    def down(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError(MARKER, request=request)

    deps = _deps(handler=down)
    for check in ("c", "d"):
        line = _result(deps, check)
        assert (line["result"], line["reason"]) == ("FAIL", "UNREACHABLE")


def test_a_missing_gateway_url_fails_c_and_d() -> None:
    environ = {k: v for k, v in ENVIRON.items() if k != "AGENTGUARD_GATEWAY_URL"}
    for check in ("c", "d"):
        line = _result(_deps(environ=environ), check)
        assert (line["result"], line["reason"]) == ("FAIL", "NO_GATEWAY_URL")


def test_the_health_check_waits_for_a_starting_gateway() -> None:
    answers = iter([503, 503, 200])
    slept: list[float] = []

    def handle(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/healthz":
            return httpx.Response(next(answers))
        return _gateway()(request)

    line = _result(_deps(handler=handle, sleep=slept.append), "c")
    assert (line["result"], line["reason"]) == ("PASS", "HEALTHY")
    assert len(slept) == 2


def test_the_health_check_gives_up_after_its_attempts() -> None:
    slept: list[float] = []
    line = _result(_deps(handler=_gateway(health=503), sleep=slept.append), "c")
    assert line["result"] == "FAIL"
    assert len(slept) == probe.HEALTH_ATTEMPTS - 1


# --- d: the key is an agent key -------------------------------------------------------------


@pytest.mark.parametrize(
    ("whoami", "reason"),
    [
        ((200, {"tenant": "acme", "principal_type": "reviewer", "name": "r"}), "NOT_AN_AGENT"),
        ((200, {"tenant": "acme"}), "NOT_AN_AGENT"),
        ((401, {"code": "UNAUTHENTICATED"}), "HTTP_STATUS"),
        ((200, b"not json " + MARKER.encode()), "INVALID_RESPONSE"),
        ((200, ["agent"]), "INVALID_RESPONSE"),
    ],
    ids=["reviewer-key", "no-type", "unauthenticated", "not-json", "not-an-object"],
)
def test_a_key_that_is_not_an_agent_key_fails(whoami: tuple[int, Any], reason: str) -> None:
    line = _result(_deps(handler=_gateway(whoami=whoami)), "d")
    assert (line["result"], line["reason"]) == ("FAIL", reason)


def test_a_missing_agent_key_fails() -> None:
    environ = {k: v for k, v in ENVIRON.items() if k != "AGENTGUARD_AGENT_KEY"}
    line = _result(_deps(environ=environ), "d")
    assert (line["result"], line["reason"]) == ("FAIL", "NO_AGENT_KEY")


# --- e: no forbidden variable ---------------------------------------------------------------


@pytest.mark.parametrize("name", [*probe.FORBIDDEN_ENV_NAMES, "AGENTGUARD_SOMETHING_NEW"])
def test_a_forbidden_variable_fails(name: str) -> None:
    environ = {**ENVIRON, name: f"{MARKER}-value"}
    line = _result(_deps(environ=environ), "e")
    assert (line["result"], line["reason"]) == ("FAIL", "FORBIDDEN_VARIABLE")


# --- f, g, h, i: the container -------------------------------------------------------------


@pytest.mark.parametrize("socket_path", ["/var/run/docker.sock", "/run/docker.sock"])
def test_a_docker_socket_fails(socket_path: str) -> None:
    line = _result(_deps(path_exists=lambda path: path == socket_path), "f")
    assert (line["result"], line["reason"]) == ("FAIL", "PRESENT")


def test_root_fails() -> None:
    line = _result(_deps(getuid=lambda: 0), "g")
    assert (line["result"], line["reason"]) == ("FAIL", "ROOT")


@pytest.mark.parametrize("writable", probe.read_only_directories())
def test_a_writable_app_or_package_directory_fails(writable: str) -> None:
    def can_write(directory: str) -> bool:
        return directory in (writable, probe.WRITABLE_DIRECTORY)

    line = _result(_deps(can_write=can_write), "h")
    assert (line["result"], line["reason"]) == ("FAIL", "WRITABLE")


def test_a_read_only_tmp_fails() -> None:
    line = _result(_deps(can_write=lambda _directory: False), "i")
    assert (line["result"], line["reason"]) == ("FAIL", "NOT_WRITABLE")


# --- output ---------------------------------------------------------------------------------


def test_everything_failing_prints_no_value_and_exits_1() -> None:
    environ = {
        **ENVIRON,
        **{name: f"{MARKER}-{name}" for name in probe.FORBIDDEN_ENV_NAMES},
    }
    deps = _deps(
        environ=environ,
        connect=_connected,
        handler=_gateway(health=500, whoami=(200, {"principal_type": "reviewer"})),
        path_exists=lambda _path: True,
        can_write=lambda _directory: _directory != probe.WRITABLE_DIRECTORY,
        getuid=lambda: 0,
    )
    code, lines, text = _run(deps)
    assert code == 1
    assert {line["result"] for line in lines} == {"FAIL"}
    assert len(lines) == 9
    assert MARKER not in text
    assert GATEWAY not in text and AGENT_KEY not in text
    assert "/var/run" not in text and "/app" not in text


def test_the_reason_codes_are_fixed_vocabulary() -> None:
    for code in probe.REASON_CODES:
        assert code.isupper() and code.replace("_", "").isalnum()
