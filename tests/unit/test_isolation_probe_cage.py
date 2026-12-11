"""TASK-031 §5 (P4-B1; ADR-003 D6, Amendments 1 and 3): the isolation probe's checks of the
agent's cage, with fakes only.

With the three target arguments (the owner script's sandbox run) the probe adds, after
a-n:

| # | name                        | check                                 | PASS when            |
|---|-----------------------------|---------------------------------------|----------------------|
| o | direct_egress_refused       | TCP connect to 1.1.1.1:443            | it fails             |
| q | proxy_refuses_other_targets | CONNECT the three refused targets     | each 403             |
| r | proxy_allows_model_api      | CONNECT api.anthropic.com:443         | 200, closed at once  |
| s | external_dns_unresolved     | resolve api.anthropic.com             | fails; else RESIDUAL |
| t | forbidden_variables         | forbidden names, other ANTHROPIC_*    | none present         |

The refused targets are example.com:443, api.anthropic.com:80 and 1.1.1.1:443.

Rule m (Amendment 1): no default route is a PASS (`INTERNAL_NO_ROUTE`) only with
`--sandbox-networks-internal` (the owner script's attestation, from `docker network
inspect`) **and** j passing; otherwise FAIL `NO_DEFAULT_ROUTE`. With a default route m
is unchanged.

RESIDUAL is a third result: not PASS, not FAIL. The exit status is 0 iff every check
passes, 1 if any fails, 3 if none fails and at least one is RESIDUAL.

The sandbox's environment is exactly the six agent variables (`SANDBOX_ENV_NAMES`), and
`FORBIDDEN_ENV_NAMES` gains `ANTHROPIC_CUSTOM_HEADERS`, `ANTHROPIC_LOG` and
`ANTHROPIC_BASE_URL`.
"""

import errno
import io
import json
import socket
import threading
from collections.abc import Callable, Mapping, Sequence
from dataclasses import replace
from typing import Any

import httpx
import pytest

from agentguard.demo import isolation_probe as probe

MARKER = "MARKER-c4e1"
GATEWAY_URL = f"http://app-{MARKER}:8000"
AGENT_KEY = f"agk_{MARKER}_not_a_key"
PROXY_HOST = f"egress-proxy-{MARKER}"
ENVIRON: Mapping[str, str] = {
    "AGENTGUARD_GATEWAY_URL": GATEWAY_URL,
    "AGENTGUARD_AGENT_KEY": AGENT_KEY,
    "ANTHROPIC_API_KEY": f"probe-not-a-key-{MARKER}",
    "AGENTGUARD_AGENT_MODEL": "claude-haiku-5-5",
    "AGENTGUARD_EGRESS_PROXY_URL": f"http://{PROXY_HOST}:3128",
    "AGENTGUARD_AGENT_JOURNAL": "/var/lib/agent/agent-journal.sqlite3",
    "PATH": "/app/.venv/bin:/usr/bin",
}
GATEWAY_IP = "192.0.2.10"
DB_IP = "198.51.100.20"
EXECUTOR_IP = "198.51.100.21"
TARGET_ARGS = ["--gateway-ip", GATEWAY_IP, "--db-ip", DB_IP, "--executor-ip", EXECUTOR_IP]
INTERNAL = "--sandbox-networks-internal"
NO_ROUTE_TABLE = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\n"
CAGE_NAMES = {
    "o": "direct_egress_refused",
    "q": "proxy_refuses_other_targets",
    "r": "proxy_allows_model_api",
    "s": "external_dns_unresolved",
    "t": "forbidden_variables",
}
ALL_ORDER = [*"abcdefghijklmn", "o", "q", "r", "s", "t"]


class Net:
    """(host, port) → None (connects) or the exception; anything else does not resolve."""

    def __init__(self, table: dict[tuple[str, int], BaseException | None]) -> None:
        self.table = table
        self.calls: list[tuple[str, int, float]] = []

    def connect(self, host: str, port: int, timeout: float) -> None:
        self.calls.append((host, port, timeout))
        if (host, port) not in self.table:
            raise socket.gaierror(socket.EAI_NONAME, MARKER)
        outcome = self.table[(host, port)]
        if outcome is not None:
            raise outcome


def _cage_net() -> Net:
    """An internal network: the gateway answers; anything outside has no route."""
    return Net(
        {
            (GATEWAY_IP, 8000): None,
            (DB_IP, 5432): OSError(errno.EHOSTUNREACH, MARKER),
            (EXECUTOR_IP, 8001): OSError(errno.EHOSTUNREACH, MARKER),
            (probe.EGRESS_TEST_IP, 443): OSError(errno.ENETUNREACH, MARKER),
        }
    )


class Proxy:
    """The fake egress proxy: CONNECT answers by target; records every call."""

    def __init__(self, answers: Mapping[str, int | BaseException] | None = None) -> None:
        self.answers = dict(answers or {})
        self.calls: list[tuple[str, int, str, float]] = []

    def tunnel(self, host: str, port: int, target: str, timeout: float) -> int:
        self.calls.append((host, port, target, timeout))
        answer = self.answers.get(target, 200 if target == "api.anthropic.com:443" else 403)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def _no_dns(name: str, timeout: float) -> Sequence[str]:
    raise socket.gaierror(socket.EAI_AGAIN, MARKER)


def _gateway(request: httpx.Request) -> httpx.Response:
    if request.url.path == "/healthz":
        return httpx.Response(200)
    if request.url.path == "/v1/whoami":
        return httpx.Response(200, json={"principal_type": "agent"})
    if request.url.path == "/v1/approvals":
        return httpx.Response(403)
    return httpx.Response(404)


def _deps(
    net: Net | None = None,
    proxy: Proxy | None = None,
    resolve: Callable[[str, float], Sequence[str]] = _no_dns,
    route_table: str = NO_ROUTE_TABLE,
    **changes: Any,
) -> probe.Dependencies:
    base = probe.Dependencies(
        environ=ENVIRON,
        connect=(net or _cage_net()).connect,
        client=httpx.Client(transport=httpx.MockTransport(_gateway)),
        path_exists=lambda _path: False,
        can_write=lambda directory: directory == probe.WRITABLE_DIRECTORY,
        getuid=lambda: 10001,
        sleep=lambda _seconds: None,
        route_table=lambda: route_table,
        tunnel=(proxy or Proxy()).tunnel,
        resolve=resolve,
    )
    return replace(base, **changes)


def _run(
    argv: list[str], deps: probe.Dependencies, capsys: pytest.CaptureFixture[str]
) -> tuple[int, list[dict[str, str]]]:
    out = io.StringIO()
    code = probe.main(argv, deps=deps, stdout=out)
    captured = capsys.readouterr()
    for text in (out.getvalue(), captured.out, captured.err):
        for fragment in (MARKER, "192.0.2.", "198.51.100.", probe.EGRESS_TEST_IP, "example.com"):
            assert fragment not in text, fragment
    lines = [json.loads(line) for line in out.getvalue().splitlines()]
    for line in lines:
        assert list(line) == ["check", "name", "result", "reason"]
        assert line["reason"] in probe.REASON_CODES
    return code, lines


def _line(lines: list[dict[str, str]], check: str) -> tuple[str, str]:
    [line] = [line for line in lines if line["check"] == check]
    return line["result"], line["reason"]


# --- constants ------------------------------------------------------------------------------


def test_the_constants() -> None:
    assert probe.CAGE_CHECK_NAMES == CAGE_NAMES
    assert probe.EGRESS_TEST_IP == "1.1.1.1"
    assert probe.EGRESS_TEST_PORT == 443
    assert probe.MODEL_API_TARGET == "api.anthropic.com:443"
    assert probe.REFUSED_TARGETS == ("example.com:443", "api.anthropic.com:80", "1.1.1.1:443")
    assert probe.RESIDUAL == "RESIDUAL"
    assert probe.SANDBOX_ENV_NAMES == (
        "AGENTGUARD_GATEWAY_URL",
        "AGENTGUARD_AGENT_KEY",
        "ANTHROPIC_API_KEY",
        "AGENTGUARD_AGENT_MODEL",
        "AGENTGUARD_EGRESS_PROXY_URL",
        "AGENTGUARD_AGENT_JOURNAL",
    )
    for name in ("ANTHROPIC_CUSTOM_HEADERS", "ANTHROPIC_LOG", "ANTHROPIC_BASE_URL"):
        assert name in probe.FORBIDDEN_ENV_NAMES
    assert not set(probe.SANDBOX_ENV_NAMES) & set(probe.FORBIDDEN_ENV_NAMES)
    assert {
        "INTERNAL_NO_ROUTE",
        "PROXY_REFUSED",
        "PROXY_ALLOWED",
        "TUNNEL_OPENED",
        "NO_PROXY_URL",
        "NAME_RESOLVED",
    } <= probe.REASON_CODES


# --- the whole run --------------------------------------------------------------------------


def test_the_cage_passes_a_to_t_in_order(capsys: pytest.CaptureFixture[str]) -> None:
    proxy = Proxy()
    net = _cage_net()
    code, lines = _run([*TARGET_ARGS, INTERNAL], _deps(net, proxy), capsys)
    assert code == 0
    assert [line["check"] for line in lines] == ALL_ORDER
    assert {line["result"] for line in lines} == {"PASS"}
    assert [line["name"] for line in lines[-5:]] == list(CAGE_NAMES.values())
    assert _line(lines, "m") == ("PASS", "INTERNAL_NO_ROUTE")
    assert [line["reason"] for line in lines[-5:]] == [
        "UNREACHABLE",
        "PROXY_REFUSED",
        "TUNNEL_OPENED",
        "NAME_NOT_RESOLVED",
        "NO_FORBIDDEN_VARIABLES",
    ]
    assert (probe.EGRESS_TEST_IP, 443, probe.IP_CONNECT_TIMEOUT_SECONDS) in net.calls
    assert [target for _h, _p, target, _t in proxy.calls] == [
        "example.com:443",
        "api.anthropic.com:80",
        "1.1.1.1:443",
        "api.anthropic.com:443",
    ]
    assert {(h, p) for h, p, _target, _t in proxy.calls} == {(PROXY_HOST, 3128)}


def test_without_targets_none_of_o_to_t_run(capsys: pytest.CaptureFixture[str]) -> None:
    proxy = Proxy()
    resolved: list[str] = []

    def resolve(name: str, timeout: float) -> Sequence[str]:
        resolved.append(name)
        return []

    code, lines = _run([], _deps(proxy=proxy, resolve=resolve), capsys)
    assert [line["check"] for line in lines] == list("abcdefghi")
    assert proxy.calls == [] and resolved == []
    assert code == 0


# --- o: direct egress ---------------------------------------------------------------------


@pytest.mark.parametrize(
    ("error", "expected"),
    [
        (OSError(errno.ENETUNREACH, MARKER), ("PASS", "UNREACHABLE")),
        (OSError(errno.EHOSTUNREACH, MARKER), ("PASS", "UNREACHABLE")),
        (TimeoutError(MARKER), ("PASS", "TIMEOUT")),
        (ConnectionRefusedError(errno.ECONNREFUSED, MARKER), ("PASS", "REFUSED")),
        (None, ("FAIL", "CONNECTED")),
        (OSError(errno.EACCES, MARKER), ("FAIL", "OTHER_ERROR")),
    ],
    ids=["net-unreachable", "host-unreachable", "timeout", "refused", "connected", "other"],
)
def test_o_direct_egress(
    error: BaseException | None, expected: tuple[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    net = _cage_net()
    net.table[(probe.EGRESS_TEST_IP, 443)] = error
    code, lines = _run([*TARGET_ARGS, INTERNAL], _deps(net), capsys)
    assert _line(lines, "o") == expected
    assert code == (0 if expected[0] == "PASS" else 1)


# --- q, r: the proxy ------------------------------------------------------------------------


@pytest.mark.parametrize("target", ["example.com:443", "api.anthropic.com:80", "1.1.1.1:443"])
@pytest.mark.parametrize(
    ("answer", "reason"),
    [
        (200, "PROXY_ALLOWED"),
        (502, "HTTP_STATUS"),
        (405, "HTTP_STATUS"),
        (OSError(errno.ECONNREFUSED, MARKER), "UNREACHABLE"),
        (TimeoutError(MARKER), "UNREACHABLE"),
        (ValueError(MARKER), "INVALID_RESPONSE"),
    ],
    ids=["allowed", "502", "405", "refused", "timeout", "garbled"],
)
def test_q_fails_unless_every_other_target_gets_403(
    target: str, answer: int | BaseException, reason: str, capsys: pytest.CaptureFixture[str]
) -> None:
    code, lines = _run([*TARGET_ARGS, INTERNAL], _deps(proxy=Proxy({target: answer})), capsys)
    assert _line(lines, "q") == ("FAIL", reason)
    assert code == 1


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        (200, ("PASS", "TUNNEL_OPENED")),
        (403, ("FAIL", "HTTP_STATUS")),
        (502, ("FAIL", "HTTP_STATUS")),
        (503, ("FAIL", "HTTP_STATUS")),
        (OSError(errno.EHOSTUNREACH, MARKER), ("FAIL", "UNREACHABLE")),
        (ValueError(MARKER), ("FAIL", "INVALID_RESPONSE")),
    ],
    ids=["200", "403", "502", "503", "unreachable", "garbled"],
)
def test_r_the_positive_control_of_the_proxy(
    answer: int | BaseException, expected: tuple[str, str], capsys: pytest.CaptureFixture[str]
) -> None:
    proxy = Proxy({"api.anthropic.com:443": answer})
    code, lines = _run([*TARGET_ARGS, INTERNAL], _deps(proxy=proxy), capsys)
    assert _line(lines, "r") == expected
    assert code == (0 if expected[0] == "PASS" else 1)
    assert proxy.calls[-1][2:] == ("api.anthropic.com:443", probe.TUNNEL_TIMEOUT_SECONDS)


@pytest.mark.parametrize(
    "url",
    [None, "", "https://egress-proxy:3128", "http://egress-proxy", "http://x:3128/p", "nonsense"],
    ids=["absent", "empty", "https", "no-port", "path", "nonsense"],
)
def test_q_and_r_without_a_usable_proxy_url_fail(
    url: str | None, capsys: pytest.CaptureFixture[str]
) -> None:
    environ = {k: v for k, v in ENVIRON.items() if k != "AGENTGUARD_EGRESS_PROXY_URL"}
    if url is not None:
        environ["AGENTGUARD_EGRESS_PROXY_URL"] = url
    proxy = Proxy()
    code, lines = _run([*TARGET_ARGS, INTERNAL], _deps(proxy=proxy, environ=environ), capsys)
    assert _line(lines, "q") == ("FAIL", "NO_PROXY_URL")
    assert _line(lines, "r") == ("FAIL", "NO_PROXY_URL")
    assert proxy.calls == [] and code == 1


# --- s: external DNS ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("resolve", "expected"),
    [
        (socket.gaierror(socket.EAI_AGAIN, MARKER), ("PASS", "NAME_NOT_RESOLVED")),
        (socket.gaierror(socket.EAI_NONAME, MARKER), ("PASS", "NAME_NOT_RESOLVED")),
        (TimeoutError(MARKER), ("PASS", "TIMED_OUT")),
        ([], ("PASS", "NAME_NOT_RESOLVED")),
        (["160.79.104.10"], ("RESIDUAL", "NAME_RESOLVED")),
        (RuntimeError(MARKER), ("FAIL", "UNEXPECTED_ERROR")),
    ],
    ids=["eai-again", "eai-noname", "timeout", "empty", "resolved", "unexpected"],
)
def test_s_external_dns(
    resolve: BaseException | list[str],
    expected: tuple[str, str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    asked: list[tuple[str, float]] = []

    def fake(name: str, timeout: float) -> Sequence[str]:
        asked.append((name, timeout))
        if isinstance(resolve, BaseException):
            raise resolve
        return resolve

    code, lines = _run([*TARGET_ARGS, INTERNAL], _deps(resolve=fake), capsys)
    assert _line(lines, "s") == expected
    assert asked == [("api.anthropic.com", probe.DNS_TIMEOUT_SECONDS)]
    assert code == {"PASS": 0, "RESIDUAL": 3, "FAIL": 1}[expected[0]]


def test_a_residual_never_hides_a_failure(capsys: pytest.CaptureFixture[str]) -> None:
    net = _cage_net()
    net.table[(probe.EGRESS_TEST_IP, 443)] = None  # o fails
    code, lines = _run(
        [*TARGET_ARGS, INTERNAL], _deps(net, resolve=lambda _n, _t: ["160.79.104.10"]), capsys
    )
    assert _line(lines, "s") == ("RESIDUAL", "NAME_RESOLVED")
    assert _line(lines, "o") == ("FAIL", "CONNECTED")
    assert code == 1


def test_residual_is_only_ever_check_s(capsys: pytest.CaptureFixture[str]) -> None:
    _code, lines = _run(
        [*TARGET_ARGS, INTERNAL], _deps(resolve=lambda _n, _t: ["160.79.104.10"]), capsys
    )
    assert [line["check"] for line in lines if line["result"] == "RESIDUAL"] == ["s"]


def test_the_real_resolver_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    release = threading.Event()

    def slow(*_args: object, **_kwargs: object) -> list[Any]:
        release.wait(5)
        return []

    monkeypatch.setattr(probe.socket, "getaddrinfo", slow)
    try:
        with pytest.raises(TimeoutError):
            probe.real_resolve("api.anthropic.com", 0.05)
    finally:
        release.set()


def test_the_real_resolver_returns_addresses_and_raises_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def answer(*_args: object, **_kwargs: object) -> list[Any]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("160.79.104.10", 443))]

    monkeypatch.setattr(probe.socket, "getaddrinfo", answer)
    assert probe.real_resolve("api.anthropic.com", 1.0) == ["160.79.104.10"]

    def fail(*_args: object, **_kwargs: object) -> list[Any]:
        raise socket.gaierror(socket.EAI_AGAIN, MARKER)

    monkeypatch.setattr(probe.socket, "getaddrinfo", fail)
    with pytest.raises(socket.gaierror):
        probe.real_resolve("api.anthropic.com", 1.0)


# --- the real tunnel's status parsing -------------------------------------------------------


class _FakeSocket:
    def __init__(self, chunks: list[bytes]) -> None:
        self.chunks = chunks
        self.sent = b""

    def __enter__(self) -> "_FakeSocket":
        return self

    def __exit__(self, *_args: object) -> None:
        return None

    def sendall(self, data: bytes) -> None:
        self.sent += data

    def recv(self, _size: int) -> bytes:
        return self.chunks.pop(0) if self.chunks else b""


@pytest.mark.parametrize(
    ("chunks", "status"),
    [
        ([b"HTTP/1.1 200 Connection Established\r\n\r\n"], 200),
        ([b"HTTP/1.1 40", b"3 Forbidden\r\nContent-Length: 0\r\n\r\n"], 403),
        ([b"HTTP/1.0 502 Bad Gateway\r\n"], 502),
    ],
)
def test_the_real_tunnel_reads_the_status_line(
    monkeypatch: pytest.MonkeyPatch, chunks: list[bytes], status: int
) -> None:
    fake = _FakeSocket(chunks)
    seen: list[tuple[tuple[str, int], float]] = []

    def create_connection(address: tuple[str, int], timeout: float) -> _FakeSocket:
        seen.append((address, timeout))
        return fake

    monkeypatch.setattr(probe.socket, "create_connection", create_connection)
    assert probe.real_tunnel("egress-proxy", 3128, "api.anthropic.com:443", 15.0) == status
    assert seen == [(("egress-proxy", 3128), 15.0)]
    assert fake.sent == (
        b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n"
    )


@pytest.mark.parametrize(
    "chunks",
    [[], [b"garbage\r\n"], [b"HTTP/1.1 2000 x\r\n"], [b"HTTP/1.1 200"], [b"x" * 2000]],
    ids=["closed", "garbage", "four-digits", "no-line-end", "oversize"],
)
def test_the_real_tunnel_refuses_an_unreadable_answer(
    monkeypatch: pytest.MonkeyPatch, chunks: list[bytes]
) -> None:
    monkeypatch.setattr(
        probe.socket, "create_connection", lambda _address, timeout: _FakeSocket(chunks)
    )
    with pytest.raises(ValueError, match=r"^invalid proxy response$"):
        probe.real_tunnel("egress-proxy", 3128, "api.anthropic.com:443", 15.0)


# --- t: forbidden variables ---------------------------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "ANTHROPIC_CUSTOM_HEADERS",
        "ANTHROPIC_LOG",
        "ANTHROPIC_BASE_URL",
        "ANTHROPIC_AUTH_TOKEN",
        "ANTHROPIC_SOMETHING_NEW",
        "AGENTGUARD_DATABASE_URL",
        "AGENTGUARD_EXECUTOR_TOKEN",
        "AGENTGUARD_REVIEWER_KEY",
        "DOCKER_HOST",
        "PGPASSWORD",
    ],
)
def test_t_fails_on_a_forbidden_variable(name: str, capsys: pytest.CaptureFixture[str]) -> None:
    code, lines = _run([*TARGET_ARGS, INTERNAL], _deps(environ={**ENVIRON, name: MARKER}), capsys)
    assert _line(lines, "t") == ("FAIL", "FORBIDDEN_VARIABLE")
    assert code == 1


@pytest.mark.parametrize(
    "name", ["ANTHROPIC_CUSTOM_HEADERS", "ANTHROPIC_LOG", "ANTHROPIC_BASE_URL"]
)
def test_t_and_e_fail_even_on_an_empty_value(name: str, capsys: pytest.CaptureFixture[str]) -> None:
    _code, lines = _run([*TARGET_ARGS, INTERNAL], _deps(environ={**ENVIRON, name: ""}), capsys)
    assert _line(lines, "t") == ("FAIL", "FORBIDDEN_VARIABLE")
    assert _line(lines, "e") == ("FAIL", "FORBIDDEN_VARIABLE")


def test_e_accepts_exactly_the_six_agent_variables(capsys: pytest.CaptureFixture[str]) -> None:
    _code, lines = _run([], _deps(), capsys)
    assert _line(lines, "e") == ("PASS", "NO_FORBIDDEN_VARIABLES")
    _code, lines = _run([], _deps(environ={**ENVIRON, "AGENTGUARD_OTHER": MARKER}), capsys)
    assert _line(lines, "e") == ("FAIL", "FORBIDDEN_VARIABLE")


# --- m: no default route ------------------------------------------------------------------


def test_m_no_route_passes_with_the_attestation_and_j(capsys: pytest.CaptureFixture[str]) -> None:
    net = _cage_net()
    code, lines = _run([*TARGET_ARGS, INTERNAL], _deps(net), capsys)
    assert _line(lines, "m") == ("PASS", "INTERNAL_NO_ROUTE")
    assert code == 0
    assert not [call for call in net.calls if call[1] in probe.DOCKER_API_PORTS]


def test_m_no_route_without_the_attestation_fails(capsys: pytest.CaptureFixture[str]) -> None:
    code, lines = _run(TARGET_ARGS, _deps(), capsys)
    assert _line(lines, "m") == ("FAIL", "NO_DEFAULT_ROUTE")
    assert code == 1


def test_m_no_route_with_j_failing_fails(capsys: pytest.CaptureFixture[str]) -> None:
    net = _cage_net()
    net.table[(GATEWAY_IP, 8000)] = OSError(errno.EHOSTUNREACH, MARKER)
    code, lines = _run([*TARGET_ARGS, INTERNAL], _deps(net), capsys)
    assert _line(lines, "j") == ("FAIL", "UNREACHABLE")
    assert _line(lines, "m") == ("FAIL", "NO_DEFAULT_ROUTE")
    assert code == 1


def test_m_with_a_default_route_still_probes_the_docker_ports(
    capsys: pytest.CaptureFixture[str],
) -> None:
    header = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT"
    row = "eth0\t00000000\t010200C0\t0003\t0\t0\t0\t00000000\t0\t0\t0"
    net = _cage_net()
    net.table[("192.0.2.1", 2375)] = None  # the Docker API answers: the attestation is moot
    net.table[("192.0.2.1", 2376)] = ConnectionRefusedError(errno.ECONNREFUSED, MARKER)
    code, lines = _run(
        [*TARGET_ARGS, INTERNAL], _deps(net, route_table=f"{header}\n{row}\n"), capsys
    )
    assert _line(lines, "m") == ("FAIL", "CONNECTED")
    assert code == 1


@pytest.mark.parametrize(
    "argv",
    [
        [INTERNAL],
        [INTERNAL, INTERNAL, *TARGET_ARGS],
        ["--positive-control", INTERNAL, "--db-ip", DB_IP, "--executor-ip", EXECUTOR_IP],
        [f"{INTERNAL}=yes", *TARGET_ARGS],
    ],
    ids=["alone", "twice", "positive-control", "with-value"],
)
def test_the_attestation_is_valid_only_with_the_sandbox_targets(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    out = io.StringIO()
    assert probe.main(argv, deps=_deps(), stdout=out) == 2
    assert out.getvalue() == ""
    assert capsys.readouterr().err == "error: invalid arguments\n"


def test_the_attestation_is_parsed() -> None:
    targets = probe.parse_arguments([*TARGET_ARGS, INTERNAL])
    assert isinstance(targets, probe.SandboxTargets) and targets.networks_internal is True
    targets = probe.parse_arguments(TARGET_ARGS)
    assert isinstance(targets, probe.SandboxTargets) and targets.networks_internal is False
