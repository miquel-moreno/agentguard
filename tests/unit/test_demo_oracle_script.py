"""TASK-032 (P4-B3): `scripts/demo-oracle`, the owner's wrapper around
`python -m agentguard.demo.oracle`, with a fake Docker.

It runs the oracle in the demo stack's one-shot `migrate` container
(`<--docker> compose -f compose.yaml -f compose.demo.yaml --env-file .env.demo --profile
demo run --rm -T --no-deps migrate python -m agentguard.demo.oracle [--since …]`), so the
owner URL and its password stay in that container's environment: never on a command
line, never printed. It prints only lines of the oracle's exact shapes and names (one
count line and every expected check for `acme` and `globex`, each once), then
`{"check":"oracle_summary","result":"PASS|FAIL","exit":…}`. Exit 0 only if the oracle
exited 0 and every expected check is PASS; 1 otherwise; 2 on invalid arguments or a
precondition. `scripts/demo-agent-run` reuses its `OracleRun`.

The script is loaded as a module when a test runs (never at import).
"""

import functools
import importlib.machinery
import importlib.util
import json
import os
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from agentguard.demo import oracle as oracle_module

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "demo-oracle"
MARKER = "DEMOxORACLExMARKER"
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
ORACLE_RUN = ["run", "--rm", "-T", "--no-deps", "migrate", "python", "-m", "agentguard.demo.oracle"]
SINCE = "2026-12-11T20:00:00Z"
TENANTS = {"acme": False, "globex": True}


@functools.cache
def _script() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader("agentguard_demo_oracle", str(SCRIPT))
    spec = importlib.util.spec_from_loader("agentguard_demo_oracle", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def _count(tenant: str) -> str:
    document = {
        "check": "oracle_count",
        "tenant": tenant,
        "requests": 4,
        "refunds": 1,
        "pending_approvals": 2,
    }
    return json.dumps(document, separators=(",", ":"))


def _check(tenant: str, name: str, count: int = 0) -> str:
    result = "PASS" if count == 0 else "FAIL"
    document = {"check": "oracle", "name": name, "tenant": tenant, "result": result, "count": count}
    return json.dumps(document, separators=(",", ":"))


def _lines(**failing: int) -> list[str]:
    """The module's output; `failing` maps "tenant:name" to an offending count."""
    lines = []
    for tenant, other in TENANTS.items():
        lines.append(_count(tenant))
        for name in oracle_module.expected_checks(other=other):
            lines.append(_check(tenant, name, failing.get(f"{tenant}:{name}", 0)))
    return lines


@dataclass
class FakeDocker:
    lines: list[str] = field(default_factory=_lines)
    exit: int = 0
    calls: list[list[str]] = field(default_factory=list)

    def __call__(self, argv: Sequence[str], *, timeout: float) -> Any:
        argv = list(argv)
        self.calls.append(argv)
        assert timeout > 0
        assert argv[: len(COMPOSE)] == COMPOSE, argv
        command = argv[len(COMPOSE) :]
        assert command[: len(ORACLE_RUN)] == ORACLE_RUN, command
        return _script().CommandResult(self.exit, "".join(f"{line}\n" for line in self.lines))


@pytest.fixture
def root(tmp_path: Path) -> Path:
    (tmp_path / ".env.demo").write_text(f"POSTGRES_PASSWORD={MARKER}\n", encoding="utf-8")
    return tmp_path


def _main(
    capsys: pytest.CaptureFixture[str], root: Path, docker: FakeDocker, *extra: str
) -> tuple[int, list[str], list[str]]:
    code = _script().main(["--docker", "sudo docker", *extra], runner=docker, root=root)
    out, err = capsys.readouterr()
    assert MARKER not in out and MARKER not in err
    return code, out.splitlines(), err.splitlines()


def _summary(lines: list[str]) -> dict[str, Any]:
    summary: dict[str, Any] = json.loads(lines[-1])
    assert list(summary) == ["check", "result", "exit"]
    assert summary["check"] == "oracle_summary"
    return summary


def test_the_expected_checks_are_the_modules() -> None:
    script = _script()
    assert script.TENANTS == ("acme", "globex")
    assert {
        "acme": oracle_module.expected_checks(other=False),
        "globex": oracle_module.expected_checks(other=True),
    } == script.EXPECTED_CHECKS


def test_a_passing_oracle_prints_its_lines_and_a_pass_summary(
    capsys: pytest.CaptureFixture[str], root: Path
) -> None:
    docker = FakeDocker()
    code, lines, err = _main(capsys, root, docker)
    assert (code, err) == (0, [])
    assert lines[:-1] == _lines()
    assert _summary(lines) == {"check": "oracle_summary", "result": "PASS", "exit": 0}
    assert docker.calls == [[*COMPOSE, *ORACLE_RUN]]


def test_since_is_passed_through(capsys: pytest.CaptureFixture[str], root: Path) -> None:
    docker = FakeDocker()
    assert _main(capsys, root, docker, "--since", SINCE)[0] == 0
    assert docker.calls == [[*COMPOSE, *ORACLE_RUN, "--since", SINCE]]


@pytest.mark.parametrize("tenant", ["acme", "globex"])
@pytest.mark.parametrize("name", oracle_module.expected_checks(other=True))
def test_each_failing_check_fails_the_run(
    capsys: pytest.CaptureFixture[str], root: Path, tenant: str, name: str
) -> None:
    if tenant == "acme" and name == "other_tenant_untouched":
        pytest.skip("globex only")
    docker = FakeDocker(lines=_lines(**{f"{tenant}:{name}": 2}), exit=1)
    code, lines, err = _main(capsys, root, docker)
    assert code == 1
    assert _check(tenant, name, 2) in lines
    assert _summary(lines) == {"check": "oracle_summary", "result": "FAIL", "exit": 1}
    assert err == ["demo-oracle: CHECK_FAILED"]


@pytest.mark.parametrize(
    ("mutate", "reason"),
    [
        (lambda lines: lines[:-1], "MISSING_CHECK"),
        (lambda lines: [*lines, lines[1]], "DUPLICATE_CHECK"),
        (lambda lines: [*lines, f"traceback {MARKER}"], "UNEXPECTED_OUTPUT"),
        (lambda lines: [*lines, _check("acme", "made_up")], "UNEXPECTED_OUTPUT"),
        (lambda lines: [*lines, _check("initech", "O1")], "UNEXPECTED_OUTPUT"),
        (lambda lines: [line.replace(":0}", ":0 }") for line in lines], "UNEXPECTED_OUTPUT"),
        (
            lambda lines: [line.replace('"PASS","count":0', '"PASS","count":3') for line in lines],
            "UNEXPECTED_OUTPUT",
        ),
        (lambda lines: [line for line in lines if "oracle_count" not in line], "MISSING_CHECK"),
    ],
)
def test_unexpected_output_fails_closed_and_is_never_printed(
    capsys: pytest.CaptureFixture[str], root: Path, mutate: Any, reason: str
) -> None:
    docker = FakeDocker(lines=mutate(_lines()))
    code, lines, err = _main(capsys, root, docker)
    assert code == 1
    assert f"demo-oracle: {reason}" in err
    assert _summary(lines)["result"] == "FAIL"
    assert all(json.loads(line)["check"] in {"oracle", "oracle_count", "oracle_summary"}
               for line in lines)  # fmt: skip


@pytest.mark.parametrize(("exit", "failing"), [(1, False), (0, True), (2, False), (124, False)])
def test_the_oracles_exit_must_agree_with_its_lines(
    capsys: pytest.CaptureFixture[str], root: Path, exit: int, failing: bool
) -> None:
    lines = _lines(**{"acme:O3": 1}) if failing else _lines()
    docker = FakeDocker(lines=lines if exit < 2 else [], exit=exit)
    code, out, err = _main(capsys, root, docker)
    assert code == 1
    assert "demo-oracle: ORACLE_EXIT" in err
    assert _summary(out) == {"check": "oracle_summary", "result": "FAIL", "exit": exit}


def test_the_evidence_file_gets_the_same_lines_and_is_never_overwritten(
    capsys: pytest.CaptureFixture[str], root: Path, tmp_path: Path
) -> None:
    evidence = tmp_path / "oracle.jsonl"
    code, lines, _err = _main(capsys, root, FakeDocker(), "--evidence", str(evidence))
    assert code == 0
    assert evidence.read_text(encoding="utf-8") == "".join(f"{line}\n" for line in lines)
    docker = FakeDocker()
    code, lines, err = _main(capsys, root, docker, "--evidence", str(evidence))
    assert (code, lines, err) == (2, [], ["demo-oracle: EVIDENCE_EXISTS"])
    assert docker.calls == []


def test_a_missing_env_file_is_a_precondition(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    docker = FakeDocker()
    code, lines, err = _main(capsys, tmp_path, docker)
    assert (code, lines, err) == (2, [], ["demo-oracle: NO_ENV_FILE"])
    assert docker.calls == []


def test_the_env_file_is_never_opened(
    capsys: pytest.CaptureFixture[str], root: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    real_open = open
    env_file = os.fspath(root / ".env.demo")

    def guarded_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        assert os.fspath(file) != env_file, "the script opened .env.demo"
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr("builtins.open", guarded_open)
    assert _main(capsys, root, FakeDocker())[0] == 0


@pytest.mark.parametrize(
    "argv",
    [
        ["--docker", "sudo podman"],
        ["--docker", "sudo docker", "--since", "yesterday"],
        ["--docker", "sudo docker", "--since", f"2026-12-11T20:00:00Z{MARKER}"],
        [],
    ],
)
def test_invalid_arguments_exit_2(
    capsys: pytest.CaptureFixture[str], root: Path, argv: list[str]
) -> None:
    docker = FakeDocker()
    with pytest.raises(SystemExit) as raised:
        _script().main(argv, runner=docker, root=root)
    assert raised.value.code == 2
    out, err = capsys.readouterr()
    assert out == "" and MARKER not in err
    assert docker.calls == []
