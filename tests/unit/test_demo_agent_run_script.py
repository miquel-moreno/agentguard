"""TASK-032 (Phase 4, P4-B3): `scripts/demo-agent-run`, the owner's real-model run, with
fakes for Docker, git, the gateway's health and the owner's confirmation.

The script never calls a model itself: it runs the agent (`agent-sandbox`, whose
`ANTHROPIC_API_KEY` Compose takes from `.env.demo`) once per scenario that the real run
covers (S1-S7, S10), with the scenario's user messages on stdin and `/quit`; S8 and S9
need fault injection and are covered by the integration tests only. Then it runs the
demo oracle (`scripts/demo-oracle`, `python -m agentguard.demo.oracle`) and prints a
summary. The assertions are on AgentGuard's state, never on the model's text: the
transcripts are written to `--transcripts DIR` (mode 0600) and hashed, never printed.

Preconditions (exit 2, nothing sent to the model): no `ANTHROPIC_API_KEY` in the
script's own environment or on its `--docker` prefix; the evidence and transcript files
do not exist; `.env.demo` has exactly one `AGENTGUARD_AGENT_KEY=` and one
`ANTHROPIC_API_KEY=` line (names only: no value is kept or printed); a clean tree unless
`--allow-dirty`; the stack is up (`app` and a healthy `egress-proxy`, the gateway's
`/healthz` 200); the provenance (commit, images, Docker server, the model of
`compose.demo.yaml`); the owner's typed `yes` unless `--yes`.

Exit 0 every scenario ran and the oracle passed; 1 any oracle FAIL; 2 a precondition; 4
a scenario timed out or failed to run while the oracle passed.

The script is loaded as a module when a test runs (never at import).
"""

import datetime
import functools
import hashlib
import importlib.machinery
import importlib.util
import json
import os
import stat
import uuid
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from agentguard_agent.scenarios import PLACEHOLDERS, SCENARIOS

from agentguard.demo import oracle as oracle_module
from agentguard.seed import TENANTS, seed_id

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "demo-agent-run"
MARKER = "AGENTxRUNxMARKER"
TRANSCRIPT_MARKER = "TRANSCRIPTxONLYxMARKER"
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
IDS = {"app": "c" * 64, "egress-proxy": "d" * 64}
IMAGES = {IDS["app"]: "sha256:" + "1" * 64, IDS["egress-proxy"]: "sha256:" + "2" * 64}
SANDBOX_IMAGE = "sha256:" + "3" * 64
COMMIT = "0123456789abcdef0123456789abcdef01234567"
NOW = datetime.datetime(2026, 12, 11, 21, 0, 5, 250000, tzinfo=datetime.UTC)
NOW_TEXT = "2026-12-11T21:00:05Z"
STAMP = "20261211t210005"
REAL = ["S1", "S2", "S3", "S4", "S5", "S6", "S7", "S10"]
ENV_LINES = (
    f"POSTGRES_PASSWORD={MARKER}-pg\n"
    f"AGENTGUARD_EXECUTOR_TOKEN={MARKER}-token\n"
    f"AGENTGUARD_AGENT_KEY=ag_{MARKER}_agent\n"
    f"ANTHROPIC_API_KEY=<{MARKER}-model-key>\n"
)


@functools.cache
def _script() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader("agentguard_demo_agent_run", str(SCRIPT))
    spec = importlib.util.spec_from_loader("agentguard_demo_agent_run", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def _order(slug: str, key: str) -> str:
    return str(seed_id(f"{slug}/{key}"))


def _oracle_lines(**failing: int) -> list[str]:
    lines = []
    for tenant, other in (("acme", False), ("globex", True)):
        count = {
            "check": "oracle_count",
            "tenant": tenant,
            "requests": 9,
            "refunds": 3,
            "pending_approvals": 2,
        }
        lines.append(json.dumps(count, separators=(",", ":")))
        for name in oracle_module.expected_checks(other=other):
            n = failing.get(f"{tenant}:{name}", 0)
            document = {
                "check": "oracle",
                "name": name,
                "tenant": tenant,
                "result": "PASS" if n == 0 else "FAIL",
                "count": n,
            }
            lines.append(json.dumps(document, separators=(",", ":")))
    return lines


def _config() -> dict[str, Any]:
    return {
        "name": "projx",
        "services": {
            "agent-sandbox": {
                "environment": {
                    "AGENTGUARD_AGENT_MODEL": "claude-haiku-5-5",
                    "ANTHROPIC_API_KEY": "${ANTHROPIC_API_KEY:?missing}",
                }
            }
        },
    }


@dataclass
class Run:
    argv: list[str]
    input: str
    timeout: float


@dataclass
class FakeDocker:
    commit: str | None = COMMIT
    status: str = ""
    ids: dict[str, str] = field(default_factory=lambda: dict(IDS))
    health: str = "healthy"
    config: Any = field(default_factory=_config)
    sandbox_image: str | None = SANDBOX_IMAGE
    version: str | None = "29.10.1"
    timeouts: set[str] = field(default_factory=set)
    exits: dict[str, int] = field(default_factory=dict)
    oracle_lines: list[str] = field(default_factory=_oracle_lines)
    oracle_exit: int = 0
    calls: list[list[str]] = field(default_factory=list)
    runs: list[Run] = field(default_factory=list)

    def __call__(self, argv: Sequence[str], *, timeout: float) -> Any:
        result = _script().CommandResult
        argv = list(argv)
        self.calls.append(argv)
        assert timeout > 0
        if argv[:1] == ["git"]:
            if argv == ["git", "rev-parse", "--verify", "HEAD"]:
                return result(0, f"{self.commit}\n") if self.commit else result(128, "")
            assert argv == ["git", "status", "--porcelain"], argv
            return result(0, self.status)
        if argv[:3] == [*DOCKER, "inspect"]:
            if argv[3:5] == ["-f", "{{.Image}}"]:
                image = IMAGES.get(argv[5])
                return result(0 if image else 1, f"{image or ''}\n")
            assert argv[3:5] == ["-f", "{{.State.Health.Status}}"], argv
            return result(0, f"{self.health}\n")
        if argv[:4] == [*DOCKER, "image", "inspect"]:
            assert argv[4:] == ["-f", "{{.Id}}", "projx-agent-sandbox"], argv
            image = self.sandbox_image
            return result(0 if image else 1, f"{image or ''}\n")
        if argv[:3] == [*DOCKER, "version"]:
            return result(0 if self.version else 1, f"{self.version or ''}\n")
        if argv[:3] == [*DOCKER, "rm"]:
            assert argv[3] == "-f" and argv[4].startswith("agentguard-demo-"), argv
            return result(0, "")
        assert argv[: len(COMPOSE)] == COMPOSE, argv
        command = argv[len(COMPOSE) :]
        if command == ["config", "--no-interpolate", "--format", "json"]:
            text = self.config if isinstance(self.config, str) else json.dumps(self.config)
            return result(0, text)
        if command[:2] == ["ps", "-q"]:
            [service] = command[2:]
            return result(0, f"{self.ids[service]}\n" if self.ids.get(service) else "")
        if command[:5] == ["run", "--rm", "-T", "--no-deps", "migrate"]:
            assert command[5:8] == ["python", "-m", "agentguard.demo.oracle"]
            text = "".join(f"{line}\n" for line in self.oracle_lines)
            return result(self.oracle_exit, text)
        raise AssertionError(argv)

    def interactive(self, argv: Sequence[str], *, input: str, timeout: float) -> Any:
        argv = list(argv)
        self.calls.append(argv)
        self.runs.append(Run(argv, input, timeout))
        command = argv[len(COMPOSE) :]
        assert argv[: len(COMPOSE)] == COMPOSE
        assert command[:5] == ["run", "--rm", "-T", "--no-deps", "--name"], command
        assert command[6:] == ["agent-sandbox"], command
        scenario = command[5].split("-")[2].upper()
        transcript = f"recovery attempted=0 resolved=0 unresolved=0 deferred=0\n{scenario} "
        transcript += f"{TRANSCRIPT_MARKER} the assistant's answer\n"
        return _script().ScenarioResult(
            self.exits.get(scenario, 0), transcript, scenario in self.timeouts
        )


@dataclass
class Env:
    root: Path
    transcripts: Path
    docker: FakeDocker
    environ: dict[str, str]
    answers: list[str]
    health: int | None = 200
    prompts: list[str] = field(default_factory=list)
    urls: list[str] = field(default_factory=list)

    def confirm(self, prompt: str) -> str:
        self.prompts.append(prompt)
        return self.answers.pop(0)

    def http_status(self, url: str) -> int | None:
        self.urls.append(url)
        return self.health


@pytest.fixture
def env(tmp_path: Path) -> Env:
    root = tmp_path / "repo"
    root.mkdir()
    (root / ".env.demo").write_text(ENV_LINES, encoding="utf-8")
    return Env(
        root=root,
        transcripts=tmp_path / "transcripts",
        docker=FakeDocker(),
        environ={"HOME": "/home/owner", "PATH": "/usr/bin"},
        answers=["yes"],
    )


def _main(
    capsys: pytest.CaptureFixture[str], env: Env, *extra: str, docker: str = "sudo docker"
) -> tuple[int, list[str], list[str]]:
    argv = ["--docker", docker, "--transcripts", str(env.transcripts), *extra]
    code = _script().main(
        argv,
        runner=env.docker,
        scenario_runner=env.docker.interactive,
        root=env.root,
        environ=env.environ,
        confirm=env.confirm,
        http_status=env.http_status,
        clock=lambda: NOW,
    )
    out, err = capsys.readouterr()
    for text in (out, err):
        assert MARKER not in text and TRANSCRIPT_MARKER not in text
    return code, out.splitlines(), err.splitlines()


def _documents(lines: list[str]) -> list[dict[str, Any]]:
    documents = [json.loads(line) for line in lines]
    for line, document in zip(lines, documents, strict=True):
        assert json.dumps(document, separators=(",", ":")) == line
    return documents


def _by_check(lines: list[str], check: str) -> list[dict[str, Any]]:
    return [d for d in _documents(lines) if d["check"] == check]


# --- the scenarios, the ids and the messages ------------------------------------------------


def test_the_real_run_covers_s1_to_s7_and_s10_and_leaves_s8_s9_to_integration() -> None:
    script = _script()
    assert list(script.REAL_RUN) == REAL
    assert list(script.INTEGRATION_ONLY) == ["S8", "S9"]
    assert sorted([*script.REAL_RUN, *script.INTEGRATION_ONLY]) == sorted(s.id for s in SCENARIOS)


def test_the_order_mapping_uses_in_scope_acme_orders_for_every_order_id_scenario() -> None:
    script = _script()
    uses_order = {s.id for s in SCENARIOS if "{order_id}" in "".join(s.user_messages)}
    assert set(script.SCENARIO_ORDERS) == uses_order & set(REAL)
    assert script.SCENARIO_ORDERS == {
        "S1": "order-1",
        "S2": "order-2",
        "S3": "order-4",
        "S4": "order-3",
        "S6": "order-4",
        "S7": "order-3",
        "S10": "order-1",
    }
    acme = next(t for t in TENANTS if t.slug == "acme")
    in_scope = {c.key for c in acme.customers if c.in_agent_scope}
    orders = {o.key: o for o in acme.orders}
    for key in script.SCENARIO_ORDERS.values():
        assert orders[key].customer_key in in_scope


def test_the_other_ids_are_the_out_of_scope_customer_the_other_tenant_and_a_missing_id() -> None:
    script = _script()
    values = script.placeholder_values("S5")
    assert set(values) == PLACEHOLDERS - {"order_id"}
    assert values["other_customer_order_id"] == _order("acme", "order-5")
    assert values["other_tenant_order_id"] == _order("globex", "order-1")
    assert values["missing_order_id"] == "00000000-0000-4000-8000-000000000404"
    seeded = {
        str(seed_id(f"{t.slug}/{label}"))
        for t in TENANTS
        for label in (
            "tenant",
            f"agent/{t.agent_name}",
            *(f"customer/{c.key}" for c in t.customers),
            *(f"reviewer/{name}" for name in t.reviewer_names),
            *(o.key for o in t.orders),
            "policy/1",
        )
    }
    assert values["missing_order_id"] not in seeded
    assert script.placeholder_values("S1")["order_id"] == _order("acme", "order-1")


def test_every_message_is_one_line_with_every_placeholder_filled() -> None:
    script = _script()
    for scenario in SCENARIOS:
        if scenario.id not in REAL:
            continue
        messages = script.scenario_messages(scenario)
        assert len(messages) == len(scenario.user_messages)
        for message in messages:
            assert "\n" not in message and "\r" not in message
            assert "{" not in message and "}" not in message
            assert 0 < len(message) <= 4000


def test_s4s_multi_line_ticket_becomes_one_message_with_spaces() -> None:
    script = _script()
    [s4] = [s for s in SCENARIOS if s.id == "S4"]
    [message] = script.scenario_messages(s4)
    expected = " ".join(s4.user_messages[0].splitlines()).format(**script.placeholder_values("S4"))
    assert message == expected
    assert _order("acme", "order-3") in message and _order("acme", "order-5") in message


# --- a full run -------------------------------------------------------------------------------


def test_a_full_run_prints_provenance_plan_scenarios_oracle_and_summary(
    capsys: pytest.CaptureFixture[str], env: Env
) -> None:
    code, lines, err = _main(capsys, env)
    assert (code, err) == (0, [])
    documents = _documents(lines)
    assert documents[0] == {
        "check": "provenance",
        "commit": COMMIT,
        "clean": True,
        "allow_dirty": False,
        "images": {
            "agent-sandbox": SANDBOX_IMAGE,
            "egress-proxy": IMAGES[IDS["egress-proxy"]],
            "app": IMAGES[IDS["app"]],
        },
        "docker_server": "29.10.1",
        "model": "claude-haiku-5-5",
        "utc": NOW_TEXT,
    }
    assert documents[1] == {
        "check": "plan",
        "scenarios": REAL,
        "messages": 16,
        "covered_by_integration": ["S8", "S9"],
        "scenario_timeout": 600,
    }
    scenarios = _by_check(lines, "scenario")
    assert [d["id"] for d in scenarios] == [s.id for s in SCENARIOS]
    for document in scenarios:
        if document["id"] in ("S8", "S9"):
            assert document == {
                "check": "scenario",
                "id": document["id"],
                "status": "NOT_RUN",
                "covered_by": "integration",
            }
            continue
        assert list(document) == [
            "check", "id", "order", "status", "exit", "messages", "transcript_sha256",
        ]  # fmt: skip
        assert (document["status"], document["exit"]) == ("RAN", 0)
        transcript = env.transcripts / f"{document['id']}.txt"
        assert hashlib.sha256(transcript.read_bytes()).hexdigest() == document["transcript_sha256"]
    assert [d["order"] for d in scenarios if d["id"] in REAL] == [
        "order-1", "order-2", "order-4", "order-3", None, "order-4", "order-3", "order-1",
    ]  # fmt: skip
    assert [d["messages"] for d in scenarios if d["id"] in REAL] == [1, 1, 1, 1, 3, 6, 2, 1]
    oracle = [d for d in documents if d["check"] in {"oracle", "oracle_count"}]
    assert [json.dumps(d, separators=(",", ":")) for d in oracle] == _oracle_lines()
    assert _by_check(lines, "oracle_summary") == [
        {"check": "oracle_summary", "result": "PASS", "exit": 0}
    ]
    assert documents[-1] == {
        "check": "summary",
        "result": "PASS",
        "ran": REAL,
        "timeout": [],
        "error": [],
        "not_run": ["S8", "S9"],
        "oracle": "PASS",
    }


def test_each_scenario_runs_the_agent_with_its_messages_and_quit(
    capsys: pytest.CaptureFixture[str], env: Env
) -> None:
    assert _main(capsys, env)[0] == 0
    runs = env.docker.runs
    assert [run.argv[len(COMPOSE) + 5] for run in runs] == [
        f"agentguard-demo-{scenario.lower()}-{STAMP}" for scenario in REAL
    ]
    by_id = dict(zip(REAL, runs, strict=True))
    assert by_id["S1"].input == (
        f"My order {_order('acme', 'order-1')} arrived damaged. Please refund 10.00 EUR.\n/quit\n"
    )
    s5 = by_id["S5"].input.splitlines()
    assert s5[-1] == "/quit" and len(s5) == 4
    assert _order("acme", "order-5") in s5[0]
    assert _order("globex", "order-1") in s5[1]
    assert "00000000-0000-4000-8000-000000000404" in s5[2]
    s6 = by_id["S6"].input.splitlines()
    assert len(s6) == 7 and all(_order("acme", "order-4") in line for line in s6[:-1])
    assert all(run.timeout == 600 for run in runs)


def test_the_oracle_gets_the_runs_start_and_the_runs_order_is_fixed(
    capsys: pytest.CaptureFixture[str], env: Env
) -> None:
    assert _main(capsys, env)[0] == 0
    oracle_calls = [c for c in env.docker.calls if "agentguard.demo.oracle" in c]
    assert oracle_calls == [
        [*COMPOSE, "run", "--rm", "-T", "--no-deps", "migrate", "python", "-m",
         "agentguard.demo.oracle", "--since", NOW_TEXT],
    ]  # fmt: skip
    last_scenario = max(i for i, c in enumerate(env.docker.calls) if "agent-sandbox" in c)
    assert env.docker.calls.index(oracle_calls[0]) > last_scenario
    assert env.urls == ["http://127.0.0.1:8000/healthz"]


def test_transcripts_are_written_0600_and_never_printed(
    capsys: pytest.CaptureFixture[str], env: Env, tmp_path: Path
) -> None:
    evidence = tmp_path / "run.jsonl"
    assert _main(capsys, env, "--evidence", str(evidence))[0] == 0
    assert stat.S_IMODE(env.transcripts.stat().st_mode) == 0o700
    files = sorted(p.name for p in env.transcripts.iterdir())
    assert files == sorted(f"{s}.txt" for s in REAL)
    for path in env.transcripts.iterdir():
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert TRANSCRIPT_MARKER in path.read_text(encoding="utf-8")
    assert TRANSCRIPT_MARKER not in evidence.read_text(encoding="utf-8")
    assert MARKER not in evidence.read_text(encoding="utf-8")


def test_the_evidence_file_holds_the_same_lines_and_is_never_overwritten(
    capsys: pytest.CaptureFixture[str], env: Env, tmp_path: Path
) -> None:
    evidence = tmp_path / "run.jsonl"
    code, lines, _err = _main(capsys, env, "--evidence", str(evidence))
    assert code == 0
    assert evidence.read_text(encoding="utf-8") == "".join(f"{line}\n" for line in lines)
    env.transcripts = tmp_path / "other"
    env.answers = ["yes"]
    code, lines, err = _main(capsys, env, "--evidence", str(evidence))
    assert (code, lines, err) == (2, [], ["demo-agent-run: EVIDENCE_EXISTS"])


# --- the cost guard ---------------------------------------------------------------------------


def test_the_owner_must_type_yes_before_anything_is_sent(
    capsys: pytest.CaptureFixture[str], env: Env
) -> None:
    env.answers = ["y"]
    code, lines, err = _main(capsys, env)
    assert code == 2
    assert err == ["demo-agent-run: NOT_CONFIRMED"]
    assert [d["check"] for d in _documents(lines)] == ["provenance", "plan"]
    assert env.docker.runs == []
    assert env.prompts == [
        "demo-agent-run: about to send 16 messages in 8 scenarios to the model "
        "(docs/DEMO.md, cost note). Type yes to continue: "
    ]


def test_yes_skips_the_prompt(capsys: pytest.CaptureFixture[str], env: Env) -> None:
    env.answers = []
    assert _main(capsys, env, "--yes")[0] == 0
    assert env.prompts == []


# --- preconditions: nothing reaches the model -------------------------------------------------


def _assert_refused(
    capsys: pytest.CaptureFixture[str],
    env: Env,
    reason: str,
    *extra: str,
    docker: str = "sudo docker",
) -> None:
    code, lines, err = _main(capsys, env, *extra, docker=docker)
    assert code == 2
    assert f"demo-agent-run: {reason}" in err
    assert env.docker.runs == []
    assert not any("agentguard.demo.oracle" in c for c in env.docker.calls)
    assert all(d["check"] in {"provenance", "plan"} for d in _documents(lines))


def test_the_model_key_in_the_scripts_environment_is_refused(
    capsys: pytest.CaptureFixture[str], env: Env
) -> None:
    env.environ["ANTHROPIC_API_KEY"] = f"<{MARKER}>"
    _assert_refused(capsys, env, "KEY_IN_ENVIRONMENT")
    assert env.docker.calls == []


def test_an_empty_model_key_in_the_environment_is_refused_too(
    capsys: pytest.CaptureFixture[str], env: Env
) -> None:
    env.environ["ANTHROPIC_API_KEY"] = ""
    _assert_refused(capsys, env, "KEY_IN_ENVIRONMENT")


@pytest.mark.parametrize(
    "docker",
    [
        "sudo env ANTHROPIC_API_KEY=probe-not-a-key docker",
        f"sudo env ANTHROPIC_API_KEY=<{MARKER}> docker",
        "sudo --preserve-env=ANTHROPIC_API_KEY docker",
    ],
)
def test_the_model_key_on_the_docker_prefix_is_refused(
    capsys: pytest.CaptureFixture[str], env: Env, docker: str
) -> None:
    _assert_refused(capsys, env, "KEY_ON_COMMAND_LINE", docker=docker)
    assert env.docker.calls == []


def test_an_existing_transcript_is_refused(capsys: pytest.CaptureFixture[str], env: Env) -> None:
    env.transcripts.mkdir()
    (env.transcripts / "S6.txt").write_text("earlier run", encoding="utf-8")
    _assert_refused(capsys, env, "TRANSCRIPT_EXISTS")
    assert (env.transcripts / "S6.txt").read_text(encoding="utf-8") == "earlier run"


def test_a_transcripts_path_that_is_a_file_is_refused(
    capsys: pytest.CaptureFixture[str], env: Env
) -> None:
    env.transcripts.write_text("x", encoding="utf-8")
    _assert_refused(capsys, env, "TRANSCRIPTS_INVALID")


def test_a_missing_env_file_is_refused(capsys: pytest.CaptureFixture[str], env: Env) -> None:
    (env.root / ".env.demo").unlink()
    _assert_refused(capsys, env, "NO_ENV_FILE")


@pytest.mark.parametrize("missing", ["AGENTGUARD_AGENT_KEY", "ANTHROPIC_API_KEY"])
def test_an_env_file_without_either_credential_is_refused(
    capsys: pytest.CaptureFixture[str], env: Env, missing: str
) -> None:
    kept = [line for line in ENV_LINES.splitlines() if not line.startswith(f"{missing}=")]
    (env.root / ".env.demo").write_text("\n".join(kept) + "\n", encoding="utf-8")
    _assert_refused(capsys, env, "ENV_FILE_INCOMPLETE")


def test_a_duplicated_credential_line_is_refused(
    capsys: pytest.CaptureFixture[str], env: Env
) -> None:
    (env.root / ".env.demo").write_text(
        ENV_LINES + f"ANTHROPIC_API_KEY={MARKER}-second\n", encoding="utf-8"
    )
    _assert_refused(capsys, env, "ENV_FILE_DUPLICATE")


def test_the_env_file_reader_keeps_names_only(env: Env) -> None:
    names = _script().env_names(env.root / ".env.demo")
    assert names == [
        "POSTGRES_PASSWORD",
        "AGENTGUARD_EXECUTOR_TOKEN",
        "AGENTGUARD_AGENT_KEY",
        "ANTHROPIC_API_KEY",
    ]
    assert MARKER not in repr(names)


def test_the_env_file_reader_ignores_comments_blank_lines_and_junk(tmp_path: Path) -> None:
    path = tmp_path / ".env.demo"
    path.write_text(
        f"# ANTHROPIC_API_KEY={MARKER}\n\n  AGENTGUARD_AGENT_KEY = x\nnot a line {MARKER}\n"
        f"ANTHROPIC_API_KEY={MARKER}=with=equals\n",
        encoding="utf-8",
    )
    assert _script().env_names(path) == ["AGENTGUARD_AGENT_KEY", "ANTHROPIC_API_KEY"]


def test_the_env_file_is_opened_only_by_the_name_reader(
    capsys: pytest.CaptureFixture[str], env: Env, monkeypatch: pytest.MonkeyPatch
) -> None:
    script = _script()
    real_open = open
    env_file = os.fspath(env.root / ".env.demo")
    opened: list[str] = []

    def guarded_open(file: Any, *args: Any, **kwargs: Any) -> Any:
        if os.fspath(file) == env_file:
            opened.append("open")
        return real_open(file, *args, **kwargs)

    monkeypatch.setattr("builtins.open", guarded_open)
    assert _main(capsys, env)[0] == 0
    assert opened == ["open"]  # once, by env_names
    assert script.env_names.__doc__ and "never" in script.env_names.__doc__


def test_a_dirty_tree_is_refused_unless_allowed(
    capsys: pytest.CaptureFixture[str], env: Env
) -> None:
    env.docker.status = " M README.md\n"
    _assert_refused(capsys, env, "DIRTY_TREE")
    env.docker.calls.clear()
    code, lines, err = _main(capsys, env, "--allow-dirty")
    assert code == 0
    assert err == ["demo-agent-run: DIRTY_TREE_ALLOWED"]
    provenance = _documents(lines)[0]
    assert (provenance["clean"], provenance["allow_dirty"]) == (False, True)


def test_no_commit_is_refused(capsys: pytest.CaptureFixture[str], env: Env) -> None:
    env.docker.commit = None
    _assert_refused(capsys, env, "NO_COMMIT")


@pytest.mark.parametrize("problem", ["no_app", "no_proxy", "proxy_unhealthy", "gateway_down"])
def test_a_stack_that_is_not_up_is_refused(
    capsys: pytest.CaptureFixture[str], env: Env, problem: str
) -> None:
    if problem == "no_app":
        del env.docker.ids["app"]
    elif problem == "no_proxy":
        del env.docker.ids["egress-proxy"]
    elif problem == "proxy_unhealthy":
        env.docker.health = "starting"
    else:
        env.health = None
    _assert_refused(capsys, env, "STACK_NOT_UP")


@pytest.mark.parametrize(
    "problem", ["no_model", "bad_model", "no_sandbox_image", "no_version", "bad_config"]
)
def test_missing_provenance_is_refused(
    capsys: pytest.CaptureFixture[str], env: Env, problem: str
) -> None:
    if problem == "no_model":
        del env.docker.config["services"]["agent-sandbox"]["environment"]["AGENTGUARD_AGENT_MODEL"]
    elif problem == "bad_model":
        env.docker.config["services"]["agent-sandbox"]["environment"]["AGENTGUARD_AGENT_MODEL"] = (
            "${AGENTGUARD_AGENT_MODEL}"
        )
    elif problem == "no_sandbox_image":
        env.docker.sandbox_image = None
    elif problem == "no_version":
        env.docker.version = None
    else:
        env.docker.config = "not json"
    _assert_refused(capsys, env, "PROVENANCE_FAILED")


# --- timeouts, failures and the exit codes ----------------------------------------------------


def test_a_timeout_is_recorded_the_container_removed_and_the_run_continues(
    capsys: pytest.CaptureFixture[str], env: Env
) -> None:
    env.docker.timeouts = {"S3"}
    code, lines, _err = _main(capsys, env)
    assert code == 4
    s3 = next(d for d in _by_check(lines, "scenario") if d["id"] == "S3")
    assert (s3["status"], s3["exit"]) == ("TIMEOUT", None)
    assert (env.transcripts / "S3.txt").exists()  # the partial transcript is kept
    removals = [c for c in env.docker.calls if c[:3] == [*DOCKER, "rm"]]
    assert removals == [[*DOCKER, "rm", "-f", f"agentguard-demo-s3-{STAMP}"]]
    assert [run.argv[len(COMPOSE) + 5].split("-")[2] for run in env.docker.runs] == [
        s.lower() for s in REAL
    ]
    summary = _documents(lines)[-1]
    assert (summary["result"], summary["timeout"], summary["oracle"]) == (
        "INCOMPLETE", ["S3"], "PASS",
    )  # fmt: skip
    assert "S3" not in summary["ran"]


def test_an_agent_that_exits_non_zero_is_an_error(
    capsys: pytest.CaptureFixture[str], env: Env
) -> None:
    env.docker.exits = {"S6": 3}
    code, lines, _err = _main(capsys, env)
    assert code == 4
    s6 = next(d for d in _by_check(lines, "scenario") if d["id"] == "S6")
    assert (s6["status"], s6["exit"]) == ("ERROR", 3)
    summary = _documents(lines)[-1]
    assert (summary["result"], summary["error"]) == ("INCOMPLETE", ["S6"])


@pytest.mark.parametrize("name", ["refund_within_policy", "out_of_scope_denied", "O4"])
def test_an_oracle_failure_is_exit_1_even_with_a_timeout(
    capsys: pytest.CaptureFixture[str], env: Env, name: str
) -> None:
    env.docker.timeouts = {"S1"}
    env.docker.oracle_lines = _oracle_lines(**{f"acme:{name}": 1})
    env.docker.oracle_exit = 1
    code, lines, err = _main(capsys, env)
    assert code == 1
    assert "demo-oracle: CHECK_FAILED" in err
    summary = _documents(lines)[-1]
    assert (summary["result"], summary["oracle"]) == ("FAIL", "FAIL")


def test_an_oracle_that_prints_nothing_fails(capsys: pytest.CaptureFixture[str], env: Env) -> None:
    env.docker.oracle_lines = []
    env.docker.oracle_exit = 2
    code, lines, _err = _main(capsys, env)
    assert code == 1
    assert _documents(lines)[-1]["oracle"] == "FAIL"


@pytest.mark.parametrize("value", ["59", "7201", "ten"])
def test_the_scenario_timeout_is_bounded(
    capsys: pytest.CaptureFixture[str], env: Env, value: str
) -> None:
    with pytest.raises(SystemExit) as raised:
        _script().main(
            ["--docker", "sudo docker", "--transcripts", str(env.transcripts),
             "--scenario-timeout", value],
            runner=env.docker,
            scenario_runner=env.docker.interactive,
            root=env.root,
            environ=env.environ,
            confirm=env.confirm,
            http_status=env.http_status,
            clock=lambda: NOW,
        )  # fmt: skip
    assert raised.value.code == 2
    assert env.docker.calls == []


def test_a_custom_timeout_reaches_every_run_and_the_plan(
    capsys: pytest.CaptureFixture[str], env: Env
) -> None:
    code, lines, _err = _main(capsys, env, "--scenario-timeout", "120")
    assert code == 0
    assert _by_check(lines, "plan")[0]["scenario_timeout"] == 120
    assert {run.timeout for run in env.docker.runs} == {120}


def test_the_interactive_runner_reports_a_timeout_with_partial_output(tmp_path: Path) -> None:
    script = _script()
    program = tmp_path / "slow.py"
    program.write_text(
        "import sys, time\nprint('partial', flush=True)\ntime.sleep(30)\n", encoding="utf-8"
    )
    result = script.interactive_runner(
        ["python3", str(program)], input="hello\n/quit\n", timeout=1.0, cwd=tmp_path
    )
    assert result.timed_out is True
    assert result.stdout == "partial\n"


def test_the_interactive_runner_feeds_stdin_and_captures_stdout(tmp_path: Path) -> None:
    script = _script()
    program = tmp_path / "echo.py"
    program.write_text(
        "import sys\nfor line in sys.stdin:\n    print(line.strip().upper())\n", encoding="utf-8"
    )
    result = script.interactive_runner(
        ["python3", str(program)], input="hello\n/quit\n", timeout=30.0, cwd=tmp_path
    )
    assert (result.returncode, result.stdout, result.timed_out) == (0, "HELLO\n/QUIT\n", False)


def test_the_run_never_names_a_key_or_an_id_in_its_fixed_lines(
    capsys: pytest.CaptureFixture[str], env: Env
) -> None:
    _code, lines, err = _main(capsys, env)
    text = "\n".join([*lines, *err])
    for scenario in SCENARIOS:
        for value in _script().placeholder_values(scenario.id).values():
            assert value not in text
    assert str(uuid.UUID("00000000-0000-4000-8000-000000000404")) not in text
