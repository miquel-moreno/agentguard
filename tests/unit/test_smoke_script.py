"""U3 (TASK-021, gate C8): the pure parts of `scripts/smoke`, with fakes only.

The script is loaded as a module when a test runs (never at import: the tests image does
not carry `scripts/`). No Docker, no network, no file: a fake runner plays Compose (and
the keys, reconcile and audit CLIs inside it), a fake HTTP layer plays the gateway, the
clock is fake and the evidence writer is captured.

- argument parsing (`--docker` prefix, `--evidence`, `--reconcile-timeout` bounds);
- the seeded constants equal `agentguard.seed`, and the amounts fall in the bands the
  steps expect (cumulative per order, PO decision C4 = B);
- the full step runner: every step in order, PASS lines, exit 0, Compose always called as
  `<prefix> compose -f compose.yaml …`;
- no secret value ever reaches stdout, stderr or the evidence (fake keys carry a marker);
- `down -v` runs after any failure (a wrong status, a failed command, a reconcile
  timeout, an unexpected exception), and the exit code is then 1.
"""

import functools
import importlib.machinery
import importlib.util
import json
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from agentguard import seed

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "smoke"
MARKER = "SMOKExSECRETxMARKER"
# Shaped like real keys (ag_<12 [a-z0-9]>_<43 [A-Za-z0-9_-]>), carrying the marker.
AGENT_KEY = "ag_agentkey0001_" + (MARKER + "A" * 43)[:43]
REVIEWER_KEY = "ag_reviewkey001_" + (MARKER + "R" * 43)[:43]
DOCKER = ["sudo", "docker"]


@functools.cache
def _smoke() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader("agentguard_smoke", str(SCRIPT))
    spec = importlib.util.spec_from_loader("agentguard_smoke", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


# --- fakes --------------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


@dataclass
class FakeStack:
    """Compose + the gateway, as the smoke test sees them through its two seams."""

    clock: Clock
    fail_on: str | None = None  # a step-ish label whose call misbehaves
    expire_after_polls: int = 2
    raise_on: str | None = None
    commands: list[list[str]] = field(default_factory=list)
    http_calls: list[dict[str, Any]] = field(default_factory=list)
    executor_running: bool = True
    polls: int = 0
    requests: dict[str, dict[str, Any]] = field(default_factory=dict)
    by_key: dict[str, str] = field(default_factory=dict)

    # -- the runner --

    def run(self, argv: Sequence[str], *, timeout: float) -> Any:
        smoke = _smoke()
        argv = list(argv)
        self.commands.append(argv)
        assert argv[:5] == [*DOCKER, "compose", "-f", "compose.yaml"]
        assert timeout > 0
        rest = argv[5:]
        self.clock.now += 1.0
        label = self._label(rest)
        if self.raise_on == label:
            raise RuntimeError("unexpected")
        if self.fail_on == label:
            return smoke.CommandResult(1, "")
        if label == "keys":
            return smoke.CommandResult(0, AGENT_KEY + "\n" if "--agent" in rest else REVIEWER_KEY)
        if label == "stop":
            self.executor_running = False
        if label == "start":
            self.executor_running = True
        if label == "executor_probe":
            return smoke.CommandResult(0, "401\n")
        if label in ("reconcile_dry", "reconcile"):
            return smoke.CommandResult(0, self._reconcile(dry_run=label == "reconcile_dry"))
        if label == "logs":
            return smoke.CommandResult(0, f"app | GET /v1/actions 201 {AGENT_KEY}\n")
        return smoke.CommandResult(0, "")

    @staticmethod
    def _label(rest: list[str]) -> str:
        if rest[0] in ("down", "up", "stop", "start", "logs"):
            return rest[0]
        if "agentguard.cli.keys" in rest:
            return "keys"
        if "agentguard.cli.reconcile" in rest:
            assert "AGENTGUARD_RECONCILE_GRACE_SECONDS=0" in rest
            return "reconcile_dry" if "--dry-run" in rest else "reconcile"
        if "agentguard.cli.audit" in rest:
            return "audit"
        if "tests" in rest:
            return "executor_probe"
        raise AssertionError(rest)

    def _unknown_id(self) -> str:
        return next(i for i, r in self.requests.items() if r["state"] == "UNKNOWN")

    def _reconcile(self, *, dry_run: bool) -> str:
        self.polls += 1
        unknown = self._unknown_id()
        ready = self.polls > self.expire_after_polls
        line = {
            "request_id": unknown,
            "tenant": "acme",
            "from_state": "UNKNOWN",
            "to_state": "EXPIRED" if ready else None,
            "result": "resolved" if ready else "skipped",
            "reason_code": "RECONCILED_NO_EFFECT" if ready else "GRACE_NOT_ELAPSED",
        }
        if ready and not dry_run:
            self.requests[unknown]["state"] = "EXPIRED"
        summary = {"resolved": int(ready), "skipped": int(not ready), "anomalies": 0}
        return json.dumps(line) + "\n" + json.dumps({**summary, "dry_run": dry_run}) + "\n"

    # -- the gateway --

    def http(
        self,
        method: str,
        path: str,
        *,
        key: Any = None,
        idempotency_key: str | None = None,
        body: Mapping[str, Any] | None = None,
    ) -> Any:
        smoke = _smoke()
        self.clock.now += 0.05
        token = None if key is None else key.reveal()
        self.http_calls.append({"method": method, "path": path, "key": token})
        response = self._answer(method, path, token, idempotency_key, body)
        if self.fail_on == path or self.fail_on == f"{method} {path}":
            return smoke.HttpResponse(500, {"code": "INTERNAL_ERROR"})
        return smoke.HttpResponse(*response)

    def _answer(
        self,
        method: str,
        path: str,
        token: str | None,
        idempotency_key: str | None,
        body: Mapping[str, Any] | None,
    ) -> tuple[int, Any]:
        if path in ("/healthz", "/readyz"):
            return 200, {"status": "ok"}
        if token is None:
            return 401, {"code": "UNAUTHORIZED"}
        if method == "POST" and path == "/v1/actions":
            assert token == AGENT_KEY and idempotency_key and body is not None
            if idempotency_key in self.by_key:
                return 200, self.requests[self.by_key[idempotency_key]]
            amount = body["arguments"]["amount_minor"]
            order = body["arguments"]["order_id"]
            if amount > 20_000:
                state = "DENIED"
            elif not self.executor_running:
                state = "UNKNOWN"
            elif amount > 5_000:
                state = "PENDING_APPROVAL"
            else:
                state = "SUCCEEDED"
            request_id = str(uuid.uuid4())
            self.requests[request_id] = {"id": request_id, "state": state, "order": order}
            self.by_key[idempotency_key] = request_id
            return 201, {"id": request_id, "state": state, "decision": {}}
        if method == "GET" and path.startswith("/v1/approvals?"):
            assert token == REVIEWER_KEY
            items = [
                {"id": f"approval-{i}", "status": "PENDING", "request": {"id": i}}
                for i, r in self.requests.items()
                if r["state"] == "PENDING_APPROVAL"
            ]
            return 200, {"items": items, "next_cursor": None}
        if method == "POST" and path.endswith("/approve"):
            assert token == REVIEWER_KEY
            request_id = path.split("/")[3].removeprefix("approval-")
            self.requests[request_id]["state"] = "SUCCEEDED"
            return 200, {"request_id": request_id, "state": "SUCCEEDED"}
        if method == "GET" and path.startswith("/v1/actions/"):
            request = self.requests[path.rsplit("/", 1)[1]]
            return 200, {"id": request["id"], "state": request["state"]}
        raise AssertionError((method, path))


@dataclass
class Run:
    code: int
    lines: list[dict[str, Any]]
    stdout: str
    stderr: str
    evidence: str
    stack: FakeStack


def _run(capsys: pytest.CaptureFixture[str], *, argv: list[str] | None = None, **stack: Any) -> Run:
    clock = Clock()
    fake = FakeStack(clock, **stack)
    written: dict[Path, str] = {}
    args = argv if argv is not None else ["--docker", "sudo docker", "--evidence", "e.jsonl"]

    def write(path: Path, text: str) -> None:
        written[path] = text

    try:
        code = _smoke().main(
            args,
            runner=fake.run,
            http=fake.http,
            write=write,
            monotonic=clock.monotonic,
            sleep=clock.sleep,
        )
    except RuntimeError:
        code = -1
    captured = capsys.readouterr()
    lines = [json.loads(line) for line in captured.out.splitlines()]
    return Run(code, lines, captured.out, captured.err, written.get(Path("e.jsonl"), ""), fake)


STEPS = [
    "down_initial",
    "up",
    "issue_agent_key",
    "issue_reviewer_key",
    "healthz",
    "readyz",
    "whoami_without_key",
    "refund_allow",
    "refund_replay",
    "refund_require_approval",
    "approval_listed",
    "approve",
    "refund_denied",
    "executor_requires_token",
    "executor_stop",
    "refund_transport_failure",
    "executor_start",
    "reconcile_wait_dry_run",
    "reconcile_run",
    "unknown_expired",
    "audit_trace_allow",
    "audit_trace_approval",
    "audit_trace_expired",
    "down_final",
    "summary",
]
FIELDS = {"step", "result", "status", "exit_code", "state", "duration_ms", "reason"}


# --- argument parsing ---------------------------------------------------------------------


def test_parse_args() -> None:
    args = _smoke().parse_args(["--docker", "sudo docker", "--evidence", "out/smoke.jsonl"])
    assert args.docker == ["sudo", "docker"]
    assert args.evidence == Path("out/smoke.jsonl")
    assert args.reconcile_timeout == 180
    args = _smoke().parse_args(["--docker", "docker", "--reconcile-timeout", "300"])
    assert (args.docker, args.evidence, args.reconcile_timeout) == (["docker"], None, 300)


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--docker", ""],
        ["--docker", "podman"],
        ["--docker", "docker", "--reconcile-timeout", "10"],
        ["--docker", "docker", "--reconcile-timeout", "x"],
        ["--docker", "docker", "--unknown"],
    ],
)
def test_invalid_arguments_exit_2_with_a_fixed_line(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as raised:
        _smoke().parse_args(argv)
    assert raised.value.code == 2
    assert capsys.readouterr().err == "error: invalid arguments (see --help)\n"


# --- the seeded constants -----------------------------------------------------------------


def test_the_seed_constants_equal_agentguard_seed() -> None:
    smoke = _smoke()
    assert smoke.SEED_NAMESPACE == seed.SEED_NAMESPACE
    [acme] = [t for t in seed.TENANTS if t.slug == smoke.TENANT]
    assert acme.agent_name == smoke.AGENT
    assert smoke.REVIEWER in acme.reviewer_names
    orders = {f"{acme.slug}/{o.key}": o for o in acme.orders}
    for label, order_id in (
        (smoke.MAIN_ORDER_LABEL, smoke.MAIN_ORDER),
        (smoke.UNKNOWN_ORDER_LABEL, smoke.UNKNOWN_ORDER),
    ):
        assert label in orders
        assert order_id == seed.seed_id(label)
        assert orders[label].currency == smoke.CURRENCY


def test_the_amounts_fall_in_the_expected_bands() -> None:
    smoke = _smoke()
    allow, approval = seed.ALLOW_LIMIT_MINOR, seed.APPROVAL_LIMIT_MINOR
    [acme] = [t for t in seed.TENANTS if t.slug == smoke.TENANT]
    totals = {f"{acme.slug}/{o.key}": o.total_minor for o in acme.orders}
    # Cumulative per order (refunded + in flight + new).
    assert allow >= smoke.ALLOW_AMOUNT
    assert allow < smoke.ALLOW_AMOUNT + smoke.APPROVAL_AMOUNT <= approval
    assert approval < smoke.DENIED_AMOUNT
    assert totals[smoke.MAIN_ORDER_LABEL] >= smoke.ALLOW_AMOUNT + smoke.APPROVAL_AMOUNT
    assert min(allow, totals[smoke.UNKNOWN_ORDER_LABEL]) >= smoke.UNKNOWN_AMOUNT
    assert smoke.UNKNOWN_ORDER_LABEL != smoke.MAIN_ORDER_LABEL


# --- the runner ---------------------------------------------------------------------------


def test_every_step_passes_in_order(capsys: pytest.CaptureFixture[str]) -> None:
    run = _run(capsys)
    assert run.code == 0
    assert [line["step"] for line in run.lines] == STEPS
    for line in run.lines:
        assert set(line) == FIELDS
        assert line["result"] == "PASS", line
        assert line["reason"] is None
        assert isinstance(line["duration_ms"], int) and line["duration_ms"] >= 0
    by_step = {line["step"]: line for line in run.lines}
    assert by_step["whoami_without_key"]["status"] == 401
    assert (by_step["refund_allow"]["status"], by_step["refund_allow"]["state"]) == (
        201,
        "SUCCEEDED",
    )
    assert (by_step["refund_replay"]["status"], by_step["refund_replay"]["state"]) == (
        200,
        "SUCCEEDED",
    )
    assert by_step["refund_require_approval"]["state"] == "PENDING_APPROVAL"
    assert by_step["approve"]["state"] == "SUCCEEDED"
    assert by_step["refund_denied"]["state"] == "DENIED"
    assert by_step["executor_requires_token"]["status"] == 401
    assert by_step["refund_transport_failure"]["state"] == "UNKNOWN"
    assert by_step["unknown_expired"]["state"] == "EXPIRED"
    assert by_step["summary"]["exit_code"] == 0
    # The evidence file holds exactly the stdout lines.
    assert run.evidence == run.stdout


def test_compose_calls(capsys: pytest.CaptureFixture[str]) -> None:
    run = _run(capsys)
    commands = [c[5:] for c in run.stack.commands]
    assert commands[0] == ["down", "-v", "--remove-orphans"]
    assert commands[1] == ["up", "-d", "--build", "--wait", "app"]
    assert commands[-1] == ["down", "-v", "--remove-orphans"]
    assert ["stop", "executor"] in commands and ["start", "executor"] in commands
    keys = [c for c in commands if "agentguard.cli.keys" in c]
    assert keys == [
        [
            "run", "--rm", "-T", "--no-deps", "migrate", "python", "-m",
            "agentguard.cli.keys", "issue", "--tenant", "acme", "--agent", "support-bot",
        ],
        [
            "run", "--rm", "-T", "--no-deps", "migrate", "python", "-m",
            "agentguard.cli.keys", "issue", "--tenant", "acme", "--reviewer", "reviewer-alice",
        ],
    ]  # fmt: skip
    traces = [c for c in commands if "agentguard.cli.audit" in c]
    assert len(traces) == 3
    assert all(c[-4:-2] == ["--tenant", "acme"] and c[-2] == "--request" for c in traces)
    probe = next(c for c in commands if "tests" in c)
    assert probe[:7] == ["--profile", "test", "run", "--rm", "-T", "--no-deps", "tests"]
    assert "Authorization" not in probe[-1]  # the executor call carries no token


def test_the_docker_prefix_is_used_verbatim(capsys: pytest.CaptureFixture[str]) -> None:
    clock = Clock()
    seen: list[list[str]] = []

    def runner(argv: Sequence[str], *, timeout: float) -> Any:
        seen.append(list(argv))
        return _smoke().CommandResult(1, "")

    smoke = _smoke().Smoke(
        docker=["docker"],
        runner=runner,
        http=FakeStack(clock).http,
        output=_smoke().Output(stdout=lambda _t: None),
        monotonic=clock.monotonic,
        sleep=clock.sleep,
        stderr=lambda _t: None,
    )
    assert smoke.run() == 1
    assert all(argv[:4] == ["docker", "compose", "-f", "compose.yaml"] for argv in seen)


def test_the_keys_reach_the_gateway(capsys: pytest.CaptureFixture[str]) -> None:
    run = _run(capsys)
    keys = {call["key"] for call in run.stack.http_calls}
    assert keys == {None, AGENT_KEY, REVIEWER_KEY}


# --- secrets ------------------------------------------------------------------------------


def test_no_secret_is_ever_printed_or_written(capsys: pytest.CaptureFixture[str]) -> None:
    for run in (_run(capsys), _run(capsys, fail_on="/v1/actions")):
        for text in (run.stdout, run.stderr, run.evidence):
            assert MARKER not in text
            assert AGENT_KEY not in text and REVIEWER_KEY not in text
    # Not even in a Compose argument list (the keys travel only in HTTP headers).
    for argv in _run(capsys).stack.commands:
        assert all(MARKER not in arg for arg in argv)


def test_the_output_guard_redacts_a_held_secret() -> None:
    smoke = _smoke()
    printed: list[str] = []
    output = smoke.Output(stdout=printed.append, secrets=[smoke.Secret(AGENT_KEY)])
    output.line({"step": "x", "state": AGENT_KEY})
    assert MARKER not in printed[0] and smoke.REDACTED in printed[0]
    assert output.lines == printed


def test_a_secret_never_shows_in_its_repr() -> None:
    secret = _smoke().Secret(AGENT_KEY)
    assert MARKER not in repr(secret) and MARKER not in str(secret)
    assert MARKER not in repr([secret])


def test_a_malformed_key_is_never_echoed(capsys: pytest.CaptureFixture[str]) -> None:
    clock = Clock()
    fake = FakeStack(clock)

    def runner(argv: Sequence[str], *, timeout: float) -> Any:
        if "agentguard.cli.keys" in argv:
            return _smoke().CommandResult(0, f"not-a-key-{MARKER}\n")
        if argv[5] == "logs":
            return _smoke().CommandResult(0, "app | started\n")
        return fake.run(argv, timeout=timeout)

    code = _smoke().main(
        ["--docker", "sudo docker"],
        runner=runner,
        http=fake.http,
        monotonic=clock.monotonic,
        sleep=clock.sleep,
    )
    captured = capsys.readouterr()
    assert code == 1
    assert MARKER not in captured.out and MARKER not in captured.err
    failed = [json.loads(line) for line in captured.out.splitlines()][2]
    assert (failed["step"], failed["result"], failed["reason"]) == (
        "issue_agent_key",
        "FAIL",
        "NO_KEY",
    )


# --- teardown on failure ------------------------------------------------------------------


def _assert_failed_then_torn_down(run: Run, failed_step: str, reason: str) -> None:
    assert run.code == 1
    steps = [line["step"] for line in run.lines]
    failed = next(line for line in run.lines if line["result"] == "FAIL")
    assert (failed["step"], failed["reason"]) == (failed_step, reason)
    assert steps[-2:] == ["down_final", "summary"]
    assert run.lines[-2]["result"] == "PASS"
    assert (run.lines[-1]["result"], run.lines[-1]["exit_code"]) == ("FAIL", 1)
    # The steps after the failure did not run.
    assert steps[: steps.index(failed_step) + 1] == STEPS[: STEPS.index(failed_step) + 1]
    assert run.stack.commands[-1][5:] == ["down", "-v", "--remove-orphans"]
    assert any(c[5] == "logs" for c in run.stack.commands)  # diagnostics to stderr


@pytest.mark.parametrize(
    ("fail_on", "step", "reason"),
    [
        ("up", "up", "EXIT_CODE"),
        ("keys", "issue_agent_key", "EXIT_CODE"),
        ("/readyz", "readyz", "STATUS"),
        ("/v1/actions", "refund_allow", "STATUS"),
        ("stop", "executor_stop", "EXIT_CODE"),
        ("audit", "audit_trace_allow", "EXIT_CODE"),
    ],
)
def test_down_runs_after_a_failed_step(
    fail_on: str, step: str, reason: str, capsys: pytest.CaptureFixture[str]
) -> None:
    _assert_failed_then_torn_down(_run(capsys, fail_on=fail_on), step, reason)


def test_down_runs_after_a_reconcile_timeout(capsys: pytest.CaptureFixture[str]) -> None:
    run = _run(capsys, expire_after_polls=10_000)
    _assert_failed_then_torn_down(run, "reconcile_wait_dry_run", "TIMEOUT")


def test_down_runs_after_an_unexpected_exception(capsys: pytest.CaptureFixture[str]) -> None:
    run = _run(capsys, raise_on="audit")
    assert run.code == -1  # the exception propagates ...
    assert run.stack.commands[-1][5:] == ["down", "-v", "--remove-orphans"]  # ... after down
    assert run.lines[-1]["step"] == "summary" and run.lines[-1]["result"] == "FAIL"
    assert run.evidence == run.stdout  # the evidence is written anyway


def test_a_failed_teardown_fails_the_run(capsys: pytest.CaptureFixture[str]) -> None:
    clock = Clock()
    fake = FakeStack(clock)
    calls = {"down": 0}

    def runner(argv: Sequence[str], *, timeout: float) -> Any:
        if argv[5] == "down":
            calls["down"] += 1
            if calls["down"] == 2:
                return _smoke().CommandResult(1, "")
        return fake.run(argv, timeout=timeout)

    code = _smoke().main(
        ["--docker", "sudo docker"],
        runner=runner,
        http=fake.http,
        monotonic=clock.monotonic,
        sleep=clock.sleep,
    )
    lines = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert code == 1
    assert (lines[-2]["step"], lines[-2]["result"]) == ("down_final", "FAIL")
    assert lines[-1]["result"] == "FAIL"
