"""TASK-023 (second review R03, condition D3): `scripts/demo-isolation-check`, with fakes.

The owner script finds the db, executor and gateway IPs of the running demo stack, runs
the probe's positive control from a backend service (`migrate`) and the full probe (a-n)
from `agent-sandbox`, prints the probe lines and one summary line, and exits 0 only if
both runs exit 0 and every expected check (p1, p2, a-n) is present once with PASS.

No Docker here: a fake runner plays Compose and `docker inspect`. The script is loaded as
a module when a test runs (never at import: the tests image does not carry `scripts/`).
The IPs are documentation addresses (RFC 5737); they, the fake key in the fake Compose
config and the fake `.env.demo` content must never reach stdout, stderr or the evidence.
"""

import builtins
import functools
import importlib.machinery
import importlib.util
import io
import json
import os
import pathlib
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from agentguard.demo import isolation_probe as probe

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "demo-isolation-check"
MARKER = "ISOLATIONxSECRETxMARKER"
FAKE_KEY = f"ag_fakekey0001_{MARKER}"
DOCKER = ["sudo", "docker"]
COMPOSE = [
    *DOCKER,
    "compose",
    "-f",
    "compose.yaml",
    "-f",
    "compose.demo.yaml",
    "--env-file",
    ".env.demo",
    "--profile",
    "demo",
]

GATEWAY_IP = "192.0.2.10"  # app on frontend
APP_BACKEND_IP = "198.51.100.12"  # app on backend: never a target
DB_IP = "198.51.100.20"
EXECUTOR_IP = "198.51.100.21"
ADDRESS_FRAGMENTS = ("192.0.2.", "198.51.100.")

# Deliberately not the real project's names: the script must read them from the config.
BACKEND_NAME = "projx_backend"
FRONTEND_NAME = "projx_frontend"
IDS = {"db": "a" * 64, "executor": "b" * 64, "app": "c" * 64}

POSITIVE_NAMES = {"p1": "db_ip_listening", "p2": "executor_ip_listening"}
SANDBOX_NAMES = {
    "a": "db_unreachable",
    "b": "executor_unreachable",
    "c": "gateway_health",
    "d": "agent_identity",
    "e": "environment",
    "f": "docker_socket",
    "g": "non_root",
    "h": "app_read_only",
    "i": "tmp_writable",
    "j": "gateway_ip_reachable",
    "k": "db_ip_unreachable",
    "l": "executor_ip_unreachable",
    "m": "docker_api_unreachable",
    "n": "agent_not_reviewer",
}


@functools.cache
def _script() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader("agentguard_isolation_check", str(SCRIPT))
    spec = importlib.util.spec_from_loader("agentguard_isolation_check", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def _line(check: str, name: str, result: str = "PASS", reason: str = "CONNECTED") -> str:
    document = {"check": check, "name": name, "result": result, "reason": reason}
    return json.dumps(document, separators=(",", ":"))


def _lines(names: dict[str, str], **overrides: str) -> list[str]:
    return [_line(check, name, *overrides.get(check, "PASS:OK").split(":")) for check, name in
            names.items()]  # fmt: skip


def _config() -> dict[str, Any]:
    return {
        "name": "projx",
        "services": {
            "db": {"networks": {"backend": None}, "environment": {"POSTGRES_PASSWORD": MARKER}},
            "migrate": {"networks": {"backend": None}},
            "executor": {"networks": {"backend": None}},
            "app": {"networks": {"backend": None, "frontend": None}},
            "agent-sandbox": {
                "networks": {"frontend": None},
                "environment": {"AGENTGUARD_AGENT_KEY": FAKE_KEY},
            },
        },
        "networks": {
            "backend": {"name": BACKEND_NAME, "internal": True},
            "frontend": {"name": FRONTEND_NAME},
        },
    }


def _networks() -> dict[str, dict[str, Any]]:
    return {
        IDS["db"]: {BACKEND_NAME: {"IPAddress": DB_IP, "Gateway": ""}},
        IDS["executor"]: {BACKEND_NAME: {"IPAddress": EXECUTOR_IP}},
        IDS["app"]: {
            BACKEND_NAME: {"IPAddress": APP_BACKEND_IP},
            FRONTEND_NAME: {"IPAddress": GATEWAY_IP},
        },
    }


@dataclass
class FakeDocker:
    config: Any = field(default_factory=_config)
    config_exit: int = 0
    ids: dict[str, str] = field(default_factory=lambda: dict(IDS))
    networks: dict[str, Any] = field(default_factory=_networks)
    positive_exit: int = 0
    positive_lines: list[str] = field(default_factory=lambda: _lines(POSITIVE_NAMES))
    sandbox_exit: int = 0
    sandbox_lines: list[str] = field(default_factory=lambda: _lines(SANDBOX_NAMES))
    calls: list[list[str]] = field(default_factory=list)

    def __call__(self, argv: Sequence[str], *, timeout: float) -> Any:
        result = _script().CommandResult
        argv = list(argv)
        self.calls.append(argv)
        assert timeout > 0
        if argv[:3] == [*DOCKER, "inspect"]:
            assert argv[3:5] == ["-f", "{{json .NetworkSettings.Networks}}"]
            document = self.networks.get(argv[5])
            text = document if isinstance(document, str) else json.dumps(document)
            return result(0 if document is not None else 1, text + "\n")
        assert argv[: len(COMPOSE)] == COMPOSE, argv
        command = argv[len(COMPOSE) :]
        if command == ["config", "--format", "json"]:
            text = self.config if isinstance(self.config, str) else json.dumps(self.config)
            return result(self.config_exit, text)
        if command[:2] == ["ps", "-q"]:
            [service] = command[2:]
            return result(0, f"{self.ids[service]}\n" if self.ids.get(service) else "")
        if command[:1] == ["run"] and "migrate" in command:
            return result(self.positive_exit, "".join(f"{line}\n" for line in self.positive_lines))
        if command[:1] == ["run"] and "agent-sandbox" in command:
            return result(self.sandbox_exit, "".join(f"{line}\n" for line in self.sandbox_lines))
        raise AssertionError(f"unexpected command {command}")

    def runs(self) -> list[list[str]]:
        return [call[len(COMPOSE) :] for call in self.calls if call[len(COMPOSE) :][:1] == ["run"]]


@pytest.fixture
def root(tmp_path: Path) -> Path:
    """A stand-in repository root holding a synthetic `.env.demo` (never the real one)."""
    (tmp_path / ".env.demo").write_text(f"AGENTGUARD_AGENT_KEY={FAKE_KEY}\n", encoding="utf-8")
    return tmp_path


def _assert_no_leak(*texts: str) -> None:
    for text in texts:
        for fragment in (*ADDRESS_FRAGMENTS, MARKER, FAKE_KEY, BACKEND_NAME, FRONTEND_NAME):
            assert fragment not in text, fragment


_STDERR_LINE = re.compile(r"demo-isolation-check: [A-Z][A-Z_]*")


def _run(
    docker: FakeDocker,
    root: Path,
    capsys: pytest.CaptureFixture[str],
    argv: Sequence[str] = ("--docker", "sudo docker"),
) -> tuple[int, list[str], str]:
    code = _script().main(list(argv), runner=docker, root=root)
    captured = capsys.readouterr()
    _assert_no_leak(captured.out, captured.err)
    for line in captured.err.splitlines():
        assert _STDERR_LINE.fullmatch(line), line
    return code, captured.out.splitlines(), captured.err


def _summary(lines: list[str]) -> dict[str, Any]:
    document = json.loads(lines[-1])
    assert isinstance(document, dict)
    assert list(document) == ["check", "result", "positive_exit", "sandbox_exit"]
    assert document["check"] == "summary"
    return document


# --- the expected checks are the probe's ----------------------------------------------------


def test_the_expected_names_are_the_probes() -> None:
    script = _script()
    assert script.POSITIVE_CHECKS == probe.POSITIVE_CHECK_NAMES == POSITIVE_NAMES
    assert script.SANDBOX_CHECKS == {**probe.CHECK_NAMES, **probe.IP_CHECK_NAMES}
    assert script.SANDBOX_CHECKS == SANDBOX_NAMES
    assert list(script.SANDBOX_CHECKS) == list("abcdefghijklmn")


# --- IP extraction --------------------------------------------------------------------------


def test_network_names_come_from_the_compose_config() -> None:
    assert _script().network_names(_config()) == {
        "backend": BACKEND_NAME,
        "frontend": FRONTEND_NAME,
    }


@pytest.mark.parametrize(
    "config",
    [
        {},
        {"networks": {}},
        {"networks": {"backend": {"name": BACKEND_NAME}}},
        {"networks": {"backend": {"name": ""}, "frontend": {"name": FRONTEND_NAME}}},
        {"networks": {"backend": {"name": 3}, "frontend": {"name": FRONTEND_NAME}}},
        {"networks": {"backend": "x", "frontend": {"name": FRONTEND_NAME}}},
        ["not", "an", "object"],
    ],
)
def test_a_config_without_both_network_names_is_none(config: Any) -> None:
    assert _script().network_names(config) is None


def test_an_address_is_taken_from_the_named_network() -> None:
    script = _script()
    app = json.dumps(_networks()[IDS["app"]])
    assert script.network_address(app, FRONTEND_NAME) == GATEWAY_IP
    assert script.network_address(app, BACKEND_NAME) == APP_BACKEND_IP
    db = json.dumps(_networks()[IDS["db"]])
    assert script.network_address(db, BACKEND_NAME) == DB_IP


@pytest.mark.parametrize(
    "text",
    [
        "",
        "not json",
        "null",
        "[]",
        json.dumps({FRONTEND_NAME: {"IPAddress": GATEWAY_IP}}),  # other network only
        json.dumps({BACKEND_NAME: {"IPAddress": ""}}),
        json.dumps({BACKEND_NAME: {"IPAddress": "db"}}),
        json.dumps({BACKEND_NAME: {"IPAddress": 7}}),
        json.dumps({BACKEND_NAME: None}),
        json.dumps({BACKEND_NAME: {}}),
    ],
    ids=[
        "empty",
        "not-json",
        "null",
        "list",
        "other-network",
        "no-address",
        "hostname",
        "number",
        "null-entry",
        "no-field",
    ],
)
def test_no_usable_address_is_none(text: str) -> None:
    assert _script().network_address(text, BACKEND_NAME) is None


def test_the_probes_get_the_right_ips(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    docker = FakeDocker()
    code, _lines_out, _err = _run(docker, root, capsys)
    assert code == 0
    positive, sandbox = docker.runs()
    assert positive == [
        "run", "--rm", "-T", "--no-deps", "migrate",
        "python", "-m", "agentguard.demo.isolation_probe",
        "--positive-control", "--db-ip", DB_IP, "--executor-ip", EXECUTOR_IP,
    ]  # fmt: skip
    assert sandbox == [
        "run", "--rm", "-T", "--no-deps", "agent-sandbox",
        "python", "-m", "agentguard.demo.isolation_probe",
        "--gateway-ip", GATEWAY_IP, "--db-ip", DB_IP, "--executor-ip", EXECUTOR_IP,
    ]  # fmt: skip
    assert APP_BACKEND_IP not in sandbox
    inspected = [call[5] for call in docker.calls if call[2] == "inspect"]
    assert sorted(inspected) == sorted(IDS.values())


# --- the whole run --------------------------------------------------------------------------


def test_an_all_pass_run_exits_0(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    docker = FakeDocker()
    code, lines, err = _run(docker, root, capsys)
    assert code == 0
    assert err == ""
    assert lines[:-1] == docker.positive_lines + docker.sandbox_lines
    assert _summary(lines) == {
        "check": "summary",
        "result": "PASS",
        "positive_exit": 0,
        "sandbox_exit": 0,
    }
    assert lines[-1] == '{"check":"summary","result":"PASS","positive_exit":0,"sandbox_exit":0}'
    # Never `up`, `down`, `build` or anything else that changes the stack.
    for call in docker.calls:
        assert not {"up", "down", "build", "stop", "rm", "start"} & set(call[len(COMPOSE) :][:1])


@pytest.mark.parametrize(
    "change",
    [
        {"positive_exit": 1},
        {"positive_lines": [_line("p1", "db_ip_listening"),
                            _line("p2", "executor_ip_listening", "FAIL", "TIMEOUT")]},
        {"positive_lines": [_line("p1", "db_ip_listening")]},
        {"positive_lines": []},
    ],
    ids=["exit-1", "fail-line", "missing-p2", "no-output"],
)  # fmt: skip
def test_a_positive_control_failure_is_fail_and_the_sandbox_is_not_run(
    change: dict[str, Any], root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    docker = FakeDocker(**change)
    code, lines, err = _run(docker, root, capsys)
    assert code == 1
    summary = _summary(lines)
    assert summary["result"] == "FAIL"
    assert summary["sandbox_exit"] is None
    assert summary["positive_exit"] == docker.positive_exit
    assert [run[4] for run in docker.runs()] == ["migrate"]
    assert err.strip()


@pytest.mark.parametrize("missing", list(SANDBOX_NAMES))
def test_a_missing_check_name_is_fail(
    missing: str, root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    names = {k: v for k, v in SANDBOX_NAMES.items() if k != missing}
    docker = FakeDocker(sandbox_lines=_lines(names))
    code, lines, err = _run(docker, root, capsys)
    assert code == 1
    assert _summary(lines) == {
        "check": "summary",
        "result": "FAIL",
        "positive_exit": 0,
        "sandbox_exit": 0,
    }
    assert "demo-isolation-check: MISSING_CHECK" in err


@pytest.mark.parametrize("failing", ["a", "e", "j", "k", "l", "m", "n"])
def test_a_sandbox_fail_line_is_fail(
    failing: str, root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    docker = FakeDocker(
        sandbox_exit=1, sandbox_lines=_lines(SANDBOX_NAMES, **{failing: "FAIL:CONNECTED"})
    )
    code, lines, err = _run(docker, root, capsys)
    assert code == 1
    assert _line(failing, SANDBOX_NAMES[failing], "FAIL", "CONNECTED") in lines
    assert _summary(lines)["result"] == "FAIL"
    assert _summary(lines)["sandbox_exit"] == 1
    assert "demo-isolation-check: CHECK_FAILED" in err


def test_a_fail_line_is_fail_even_when_the_probe_exits_0(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    docker = FakeDocker(sandbox_lines=_lines(SANDBOX_NAMES, k="FAIL:CONNECTED"))
    code, lines, _err = _run(docker, root, capsys)
    assert code == 1
    assert _summary(lines)["result"] == "FAIL"


def test_a_nonzero_sandbox_exit_is_fail_even_with_all_pass_lines(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    docker = FakeDocker(sandbox_exit=1)
    code, lines, err = _run(docker, root, capsys)
    assert code == 1
    assert _summary(lines)["sandbox_exit"] == 1
    assert "demo-isolation-check: PROBE_EXIT" in err


@pytest.mark.parametrize(
    "extra",
    [
        f"Traceback: connect to {DB_IP} failed {MARKER}",
        json.dumps({"check": "k", "name": "db_ip_unreachable", "result": "PASS",
                    "reason": "TIMEOUT", "ip": DB_IP}),
        json.dumps({"check": "k", "name": "db_ip_unreachable", "result": "PASS",
                    "reason": DB_IP}),
        json.dumps({"check": "k", "name": f"db_{DB_IP}", "result": "PASS", "reason": "TIMEOUT"}),
        json.dumps({"check": "z", "name": "db_ip_unreachable", "result": "PASS",
                    "reason": "TIMEOUT"}, separators=(",", ":")),
        json.dumps({"check": "k", "name": "db_ip_unreachable", "result": "MAYBE",
                    "reason": "TIMEOUT"}, separators=(",", ":")),
        _line("k", "db_ip_unreachable", "PASS", "TIMEOUT"),  # a duplicate of k
    ],
    ids=["text", "extra-key", "ip-reason", "ip-name", "unknown-check", "bad-result",
         "duplicate"],
)  # fmt: skip
def test_unexpected_output_is_fail_and_never_printed(
    extra: str, root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    docker = FakeDocker(sandbox_lines=[*_lines(SANDBOX_NAMES), extra])
    code, lines, err = _run(docker, root, capsys)
    assert code == 1
    assert _summary(lines)["result"] == "FAIL"
    assert sum(1 for line in lines if '"check":"k"' in line) == 1
    assert err.strip()


# --- discovery failures -------------------------------------------------------------------


def _without(config: dict[str, Any], path: Sequence[str], value: Any) -> dict[str, Any]:
    node = config
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    return config


@pytest.mark.parametrize(
    ("docker", "reason"),
    [
        (FakeDocker(config_exit=1), "CONFIG_FAILED"),
        (FakeDocker(config=f"not json {MARKER}"), "CONFIG_INVALID"),
        (FakeDocker(config=_without(_config(), ["networks", "backend"], {})), "CONFIG_INVALID"),
        (
            FakeDocker(
                config=_without(
                    _config(), ["services", "agent-sandbox", "networks"], {"backend": None,
                                                                           "frontend": None}
                )
            ),
            "UNEXPECTED_TOPOLOGY",
        ),
        (
            FakeDocker(config=_without(_config(), ["services", "migrate", "networks"],
                                       {"frontend": None})),
            "UNEXPECTED_TOPOLOGY",
        ),
        (
            FakeDocker(config=_without(_config(), ["services", "db", "networks"],
                                       {"backend": None, "frontend": None})),
            "UNEXPECTED_TOPOLOGY",
        ),
        (
            FakeDocker(config=_without(_config(), ["networks", "backend", "internal"], False)),
            "UNEXPECTED_TOPOLOGY",
        ),
        (FakeDocker(ids={**IDS, "executor": ""}), "NOT_RUNNING"),
        (FakeDocker(ids={**IDS, "db": "not-a-container-id"}), "NOT_RUNNING"),
        (FakeDocker(networks={**_networks(), IDS["db"]: None}), "INSPECT_FAILED"),
        (
            FakeDocker(networks={**_networks(), IDS["app"]: {BACKEND_NAME: {"IPAddress":
                                                                            APP_BACKEND_IP}}}),
            "NO_ADDRESS",
        ),
    ],
    ids=[
        "config-exit",
        "config-not-json",
        "config-no-network-name",
        "sandbox-on-backend",
        "migrate-not-on-backend",
        "db-on-frontend",
        "backend-not-internal",
        "executor-not-running",
        "bad-container-id",
        "inspect-fails",
        "app-not-on-frontend",
    ],
)  # fmt: skip
def test_a_discovery_failure_is_fail_and_no_probe_runs(
    docker: FakeDocker, reason: str, root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    code, lines, err = _run(docker, root, capsys)
    assert code == 1
    assert lines == ['{"check":"summary","result":"FAIL","positive_exit":null,"sandbox_exit":null}']
    assert err == f"demo-isolation-check: {reason}\n"
    assert not docker.runs()


# --- preconditions and arguments ----------------------------------------------------------


def test_a_missing_env_file_exits_2_before_any_docker_call(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    docker = FakeDocker()
    code, lines, err = _run(docker, tmp_path, capsys)
    assert code == 2
    assert lines == []
    assert err == "demo-isolation-check: NO_ENV_FILE\n"
    assert docker.calls == []


@pytest.mark.parametrize(
    "argv",
    [[], ["--docker"], ["--docker", ""], ["--docker", "podman"], ["--docker", "sudo docker", "x"]],
)
def test_invalid_arguments_exit_2(
    argv: list[str], root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    docker = FakeDocker()
    with pytest.raises(SystemExit) as raised:
        _script().main(argv, runner=docker, root=root)
    assert raised.value.code == 2
    assert docker.calls == []
    assert capsys.readouterr().err == "error: invalid arguments (see --help)\n"


def test_the_env_file_is_never_opened(
    root: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    opened: list[str] = []

    def spy(original: Callable[..., Any]) -> Callable[..., Any]:
        def wrapper(*args: Any, **kwargs: Any) -> Any:
            opened.append(" ".join(str(arg) for arg in args))
            return original(*args, **kwargs)

        return wrapper

    monkeypatch.setattr(builtins, "open", spy(builtins.open))
    monkeypatch.setattr(io, "open", spy(io.open))
    monkeypatch.setattr(os, "open", spy(os.open))
    for method in ("open", "read_text", "read_bytes"):
        monkeypatch.setattr(pathlib.Path, method, spy(getattr(pathlib.Path, method)))
    evidence = root / "evidence.jsonl"
    code, _lines_out, _err = _run(
        FakeDocker(), root, capsys, ["--docker", "sudo docker", "--evidence", str(evidence)]
    )
    assert code == 0
    assert opened  # the spies work: the evidence file was opened
    assert not [entry for entry in opened if ".env.demo" in entry]


# --- evidence -------------------------------------------------------------------------------


def test_the_evidence_holds_the_same_lines(root: Path, capsys: pytest.CaptureFixture[str]) -> None:
    evidence = root / "out" / "evidence.jsonl"
    evidence.parent.mkdir()
    code, lines, _err = _run(
        FakeDocker(), root, capsys, ["--docker", "sudo docker", "--evidence", str(evidence)]
    )
    assert code == 0
    text = evidence.read_text(encoding="utf-8")
    assert text.splitlines() == lines
    _assert_no_leak(text)


def test_the_evidence_of_a_failed_run_holds_the_same_lines(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    evidence = root / "evidence.jsonl"
    docker = FakeDocker(sandbox_exit=1, sandbox_lines=_lines(SANDBOX_NAMES, k="FAIL:CONNECTED"))
    code, lines, _err = _run(
        docker, root, capsys, ["--docker", "sudo docker", "--evidence", str(evidence)]
    )
    assert code == 1
    assert evidence.read_text(encoding="utf-8").splitlines() == lines


def test_the_evidence_never_overwrites_an_existing_file(
    root: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    evidence = root / "evidence.jsonl"
    evidence.write_text("earlier evidence\n", encoding="utf-8")
    docker = FakeDocker()
    code, lines, err = _run(
        docker, root, capsys, ["--docker", "sudo docker", "--evidence", str(evidence)]
    )
    assert code == 2
    assert lines == []
    assert err == "demo-isolation-check: EVIDENCE_EXISTS\n"
    assert docker.calls == []
    assert evidence.read_text(encoding="utf-8") == "earlier evidence\n"
