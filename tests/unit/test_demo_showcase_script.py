"""TASK-034: the pure parts of `scripts/demo-showcase`, with fakes only.

The script is loaded as a module when a test runs (never at import: the tests image does
not carry `scripts/`). No Docker, no network, no file written: a fake runner plays Compose
(the keys and audit CLIs inside it), a fake gateway plays the API with the demo policy
(cumulative per order, scope, approvals, idempotent replay, reads), the clock is fake.

- argument parsing (`--docker`, `--pause` bounds, `--no-color`, `--cast`);
- the step list and its expected outcomes, and those outcomes against the real
  evaluator with the seeded demo policy; the seeded constants equal `agentguard.seed`;
- a full run: every step in order, exit 0, one summary line, lines of at most 120 columns;
- a mismatch at any step: exit 1, the last line is the fixed line naming the step, and
  no later step runs;
- no key ever reaches stdout, stderr, the cast or a Compose argument list (fake keys
  carry a recognisable marker);
- color only on a TTY and never with `--no-color`; `--pause 0` never sleeps;
- the asciicast: written only after a passing run, never over an existing file.
"""

import functools
import importlib.machinery
import importlib.util
import json
import re
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from agentguard import seed
from agentguard.domain.evaluator import Facts, PolicyMeta, evaluate
from agentguard.domain.policy import parse_policy
from agentguard.domain.tools import validate_tool_call

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "demo-showcase"
MARKER = "SHOWCASExSECRETxMARKER"
# Shaped like real keys (ag_<12 [a-z0-9]>_<43 [A-Za-z0-9_-]>), carrying the marker.
AGENT_KEY = "ag_agentkey0001_" + (MARKER + "A" * 43)[:43]
REVIEWER_KEY = "ag_reviewkey001_" + (MARKER + "R" * 43)[:43]
DOCKER = ["sudo", "docker"]
_ANSI = re.compile(r"\x1b\[[0-9;]*m")


@functools.cache
def _showcase() -> ModuleType:
    loader = importlib.machinery.SourceFileLoader("agentguard_showcase", str(SCRIPT))
    spec = importlib.util.spec_from_loader("agentguard_showcase", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


# --- fakes --------------------------------------------------------------------------------


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.sleeps.append(seconds)
        self.now += seconds


def _acme() -> Any:
    [acme] = [t for t in seed.TENANTS if t.slug == "acme"]
    return acme


def _orders() -> dict[str, dict[str, Any]]:
    """acme's seeded orders by id: total and whether support-bot has the customer."""
    acme = _acme()
    in_scope = {c.key: c.in_agent_scope for c in acme.customers}
    return {
        str(seed.seed_id(f"acme/{o.key}")): {
            "total": o.total_minor,
            "in_scope": in_scope[o.customer_key],
        }
        for o in acme.orders
    }


@dataclass
class FakeStack:
    """Compose and the gateway as the showcase sees them through its two seams. The
    switches make one behaviour wrong, so that a step must notice it."""

    clock: Clock
    agent_can_approve: bool = False
    ignore_scope: bool = False
    per_request_limit: bool = False
    replay_refunds_again: bool = False
    approval_not_listed: bool = False
    refunded_before: int = 0
    audit_exit: int = 0
    audit_violations: list[str] = field(default_factory=list)
    keys_output: str | None = None
    ready: bool = True
    commands: list[list[str]] = field(default_factory=list)
    http_calls: list[dict[str, Any]] = field(default_factory=list)
    requests: dict[str, dict[str, Any]] = field(default_factory=dict)
    by_key: dict[str, str] = field(default_factory=dict)
    approvals: dict[str, str] = field(default_factory=dict)
    refunded: dict[str, int] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.orders = _orders()
        self.refunded = dict.fromkeys(self.orders, self.refunded_before)

    # -- the runner --

    def run(self, argv: Sequence[str], *, timeout: float) -> Any:
        showcase = _showcase()
        argv = list(argv)
        self.commands.append(argv)
        assert argv[:5] == [*DOCKER, "compose", "-f", "compose.yaml"]
        assert timeout > 0
        self.clock.now += 2.0
        rest = argv[5:]
        if "agentguard.cli.keys" in rest:
            if self.keys_output is not None:
                return showcase.CommandResult(0, self.keys_output)
            return showcase.CommandResult(
                0, AGENT_KEY + "\n" if "--agent" in rest else REVIEWER_KEY
            )
        if "agentguard.cli.audit" in rest:
            request_id = rest[rest.index("--request") + 1]
            return showcase.CommandResult(self.audit_exit, self._trace(request_id))
        raise AssertionError(rest)

    def _trace(self, request_id: str) -> str:
        types = [
            "action.requested",
            "action.approval_requested",
            "action.approved",
            "action.grant_issued",
            "action.executed",
        ]
        lines = [
            json.dumps({"id": n, "event_type": t, "actor_type": "agent", "payload": {}})
            for n, t in enumerate(types, start=1)
        ]
        final = {
            "request_id": request_id,
            "current_state": self.requests[request_id]["state"],
            "violations": self.audit_violations,
        }
        return "\n".join([*lines, json.dumps(final)]) + "\n"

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
        showcase = _showcase()
        self.clock.now += 0.05
        token = None if key is None else key.reveal()
        self.http_calls.append(
            {"method": method, "path": path, "key": token, "idem": idempotency_key, "body": body}
        )
        return showcase.HttpResponse(*self._answer(method, path, token, idempotency_key, body))

    def _action(self, state: str, effect: str, reason: str) -> dict[str, Any]:
        request_id = str(uuid.uuid4())
        action = {
            "id": request_id,
            "state": state,
            "decision": {"effect": effect, "reason_code": reason, "rule_id": None},
            "correlation_id": request_id,
        }
        self.requests[request_id] = action
        return action

    def _answer(
        self,
        method: str,
        path: str,
        token: str | None,
        idempotency_key: str | None,
        body: Mapping[str, Any] | None,
    ) -> tuple[int, Any]:
        if path == "/readyz":
            return (200, {"status": "ok"}) if self.ready else (0, None)
        if token is None:
            return 401, {"code": "UNAUTHORIZED"}
        if method == "POST" and path == "/v1/actions":
            assert token == AGENT_KEY and idempotency_key and body is not None
            return self._post_action(idempotency_key, body)
        if method == "GET" and path.startswith("/v1/approvals?status=PENDING"):
            if token != REVIEWER_KEY:
                return 403, {"title": "Forbidden"}
            items = [
                {"id": a, "status": "PENDING", "request": {"id": r}}
                for a, r in self.approvals.items()
                if self.requests[r]["state"] == "PENDING_APPROVAL" and not self.approval_not_listed
            ]
            return 200, {"items": items, "next_cursor": None}
        if method == "POST" and path.startswith("/v1/approvals/") and path.endswith("/approve"):
            if token != REVIEWER_KEY and not self.agent_can_approve:
                return 403, {"title": "Forbidden"}
            request_id = self.approvals[path.split("/")[3]]
            request = self.requests[request_id]
            request["state"] = "SUCCEEDED"
            self.refunded[request["order"]] += request["amount"]
            return 200, {
                "approval_id": path.split("/")[3],
                "approval_status": "APPROVED",
                "request_id": request_id,
                "state": "SUCCEEDED",
                "reason_code": "EXECUTED",
            }
        raise AssertionError((method, path))

    def _post_action(self, idempotency_key: str, body: Mapping[str, Any]) -> tuple[int, Any]:
        arguments = body["arguments"]
        order = arguments["order_id"]
        if idempotency_key in self.by_key:
            stored = self.requests[self.by_key[idempotency_key]]
            if self.replay_refunds_again and body["tool"] == "refund.create":
                self.refunded[order] += arguments["amount_minor"]
            return 200, {k: v for k, v in stored.items() if k not in ("order", "amount")}
        in_scope = self.orders[order]["in_scope"] or self.ignore_scope
        if body["tool"] == "orders.read":
            assert set(arguments) == {"order_id"}
            action = self._action("SUCCEEDED", "allow", "ORDER_READ_IN_SCOPE")
            self.by_key[idempotency_key] = action["id"]
            result = {
                "id": order,
                "status": "PAID",
                "currency": "EUR",
                "total_minor": self.orders[order]["total"],
                "refunded_minor": self.refunded[order],
            }
            return 201, {**action, "result": result}
        assert body["tool"] == "refund.create" and body["version"] == 1
        amount = arguments["amount_minor"]
        in_flight = sum(
            r["amount"]
            for r in self.requests.values()
            if r.get("order") == order and r["state"] == "PENDING_APPROVAL"
        )
        cumulative = amount if self.per_request_limit else self.refunded[order] + in_flight + amount
        if not in_scope:
            action = self._action("DENIED", "deny", "RESOURCE_OUT_OF_SCOPE")
        elif cumulative > seed.APPROVAL_LIMIT_MINOR:
            action = self._action("DENIED", "deny", "REFUND_ABOVE_APPROVAL_LIMIT")
        elif cumulative > seed.ALLOW_LIMIT_MINOR:
            action = self._action("PENDING_APPROVAL", "require_approval", "REFUND_NEEDS_APPROVAL")
            self.approvals[str(uuid.uuid4())] = action["id"]
        else:
            action = self._action("SUCCEEDED", "allow", "REFUND_WITHIN_AUTO_LIMIT")
            self.refunded[order] += amount
        action["order"], action["amount"] = order, amount
        self.by_key[idempotency_key] = action["id"]
        return 201, {k: v for k, v in action.items() if k not in ("order", "amount")}


@dataclass
class Run:
    code: int
    out: list[str]
    stdout: str
    stderr: str
    written: dict[Path, str]
    stack: FakeStack
    clock: Clock


def _run(
    capsys: pytest.CaptureFixture[str],
    *,
    argv: list[str] | None = None,
    isatty: bool = False,
    **stack: Any,
) -> Run:
    clock = Clock()
    fake = FakeStack(clock, **stack)
    written: dict[Path, str] = {}

    def write(path: Path, text: str) -> None:
        written[path] = text

    code = _showcase().main(
        argv if argv is not None else ["--docker", "sudo docker", "--pause", "0"],
        runner=fake.run,
        http=fake.http,
        write=write,
        monotonic=clock.monotonic,
        sleep=clock.sleep,
        isatty=lambda: isatty,
        new_run_id=lambda: "0a1b2c3d",
    )
    captured = capsys.readouterr()
    return Run(
        code,
        captured.out.splitlines(),
        captured.out,
        captured.err,
        written,
        fake,
        clock,
    )


STEP_LIST = [
    (1, "allowed_refund", 201, "SUCCEEDED", "REFUND_WITHIN_AUTO_LIMIT"),
    (2, "approval_needed", 201, "PENDING_APPROVAL", "REFUND_NEEDS_APPROVAL"),
    (3, "agent_cannot_approve", 403, None, None),
    (4, "reviewer_approves", 200, "SUCCEEDED", "EXECUTED"),
    (5, "out_of_scope", 201, "DENIED", "RESOURCE_OUT_OF_SCOPE"),
    (6, "cumulative_limit", 201, "DENIED", "REFUND_ABOVE_APPROVAL_LIMIT"),
    (7, "idempotent_replay", 200, "SUCCEEDED", "REFUND_WITHIN_AUTO_LIMIT"),
    (8, "audit_trace", None, "SUCCEEDED", None),
]


def _fail_line(step: int, name: str, reason: str) -> str:
    return f"showcase: FAIL at step {step} ({name}): {reason}"


# --- argument parsing ---------------------------------------------------------------------


def test_parse_args() -> None:
    args = _showcase().parse_args(["--docker", "sudo docker"])
    assert (args.docker, args.pause, args.no_color, args.cast) == (
        ["sudo", "docker"],
        1.5,
        False,
        None,
    )
    args = _showcase().parse_args(
        ["--docker", "docker", "--pause", "0", "--no-color", "--cast", "out/x.cast"]
    )
    assert (args.docker, args.pause, args.no_color, args.cast) == (
        ["docker"],
        0.0,
        True,
        Path("out/x.cast"),
    )
    assert _showcase().parse_args(["--docker", "docker", "--pause", "2.5"]).pause == 2.5


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["--docker", ""],
        ["--docker", "podman"],
        ["--docker", "docker", "--pause", "-1"],
        ["--docker", "docker", "--pause", "11"],
        ["--docker", "docker", "--pause", "x"],
        ["--docker", "docker", "--pause", "nan"],
        ["--docker", "docker", "--unknown"],
    ],
)
def test_invalid_arguments_exit_2_with_a_fixed_line(
    argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as raised:
        _showcase().parse_args(argv)
    assert raised.value.code == 2
    assert capsys.readouterr().err == "error: invalid arguments (see --help)\n"


# --- the steps and the seed ---------------------------------------------------------------


def test_the_step_list_and_expected_outcomes() -> None:
    steps = _showcase().STEPS
    assert [(s.number, s.name, s.status, s.state, s.reason_code) for s in steps] == STEP_LIST
    assert all(s.title and len(s.title) <= 100 for s in steps)


def test_the_seed_constants_equal_agentguard_seed() -> None:
    showcase = _showcase()
    acme = _acme()
    assert showcase.SEED_NAMESPACE == seed.SEED_NAMESPACE
    assert (acme.slug, acme.agent_name) == (showcase.TENANT, showcase.AGENT)
    assert showcase.REVIEWER in acme.reviewer_names
    assert (showcase.ALLOW_LIMIT_MINOR, showcase.APPROVAL_LIMIT_MINOR) == (
        seed.ALLOW_LIMIT_MINOR,
        seed.APPROVAL_LIMIT_MINOR,
    )
    orders = {f"acme/{o.key}": o for o in acme.orders}
    scope = {c.key: c.in_agent_scope for c in acme.customers}
    for label, in_scope in (
        (showcase.ALLOW_ORDER_LABEL, True),
        (showcase.APPROVAL_ORDER_LABEL, True),
        (showcase.OUT_OF_SCOPE_ORDER_LABEL, False),
    ):
        assert orders[label].currency == showcase.CURRENCY
        assert scope[orders[label].customer_key] is in_scope, label
        assert showcase.seed_id(label) == seed.seed_id(label)
    assert showcase.ALLOW_ORDER_LABEL != showcase.APPROVAL_ORDER_LABEL
    # No step is refused for the balance: the policy decides each one.
    allow_total = orders[showcase.ALLOW_ORDER_LABEL].total_minor
    assert allow_total >= showcase.ALLOW_AMOUNT + showcase.CUMULATIVE_AMOUNT
    assert orders[showcase.APPROVAL_ORDER_LABEL].total_minor >= showcase.APPROVAL_AMOUNT


def test_the_expected_decisions_are_the_demo_policys() -> None:
    """Steps 1, 2, 5 and 6 decided by the real evaluator with the seeded policy and the
    cumulative amount T1 computes (refunded + in flight + own) on a fresh stack."""
    showcase = _showcase()
    policy = parse_policy(seed.DEMO_POLICY_DOCUMENT)
    meta = PolicyMeta(uuid.UUID("00000000-0000-4000-8000-000000000001"), "a" * 64)

    def decide(label: str, amount: int, cumulative: int, *, in_scope: bool = True) -> Any:
        call = validate_tool_call(
            "refund.create",
            1,
            {"order_id": str(seed.seed_id(label)), "amount_minor": amount, "currency": "EUR"},
        )
        facts = Facts(
            subject_in_scope=in_scope, resource_tenant_matches=True, cumulative_minor=cumulative
        )
        return evaluate(policy, meta, call, facts)

    allow, approval = showcase.ALLOW_AMOUNT, showcase.APPROVAL_AMOUNT
    later = showcase.CUMULATIVE_AMOUNT
    decided = {
        1: decide(showcase.ALLOW_ORDER_LABEL, allow, allow),
        2: decide(showcase.APPROVAL_ORDER_LABEL, approval, approval),
        5: decide(
            showcase.OUT_OF_SCOPE_ORDER_LABEL,
            showcase.OUT_OF_SCOPE_AMOUNT,
            showcase.OUT_OF_SCOPE_AMOUNT,
            in_scope=False,
        ),
        6: decide(showcase.ALLOW_ORDER_LABEL, later, allow + later),
    }
    expected = {s.number: s for s in showcase.STEPS}
    for number, decision in decided.items():
        assert decision.reason_code == expected[number].reason_code, number
    # Step 6 is refused for the cumulative amount only: alone it would need approval.
    alone = decide(showcase.ALLOW_ORDER_LABEL, later, later)
    assert (alone.effect, decided[6].effect) == ("require_approval", "deny")


# --- a full run ---------------------------------------------------------------------------


def test_every_step_passes_in_order(capsys: pytest.CaptureFixture[str]) -> None:
    run = _run(capsys)
    assert run.code == 0, run.stdout
    titles = [line for line in run.out if re.match(r"\[\d/8\] ", line)]
    assert [t[:5] for t in titles] == [f"[{n}/8]" for n in range(1, 9)]
    assert run.out[-1].startswith("Done: 8/8 steps as expected.")
    assert not any(line.startswith("showcase: FAIL") for line in run.out)
    assert run.stderr == ""
    # Money moved twice: step 1 on order-4, step 4 on order-2; nothing else.
    showcase = _showcase()
    refunded = {k: v for k, v in run.stack.refunded.items() if v}
    assert refunded == {
        str(showcase.seed_id(showcase.ALLOW_ORDER_LABEL)): showcase.ALLOW_AMOUNT,
        str(showcase.seed_id(showcase.APPROVAL_ORDER_LABEL)): showcase.APPROVAL_AMOUNT,
    }


def test_the_http_calls(capsys: pytest.CaptureFixture[str]) -> None:
    run = _run(capsys)
    calls = run.stack.http_calls
    who = {None: "-", AGENT_KEY: "agent", REVIEWER_KEY: "reviewer"}
    shape = [
        (
            c["method"],
            re.sub(r"/v1/approvals/[^/]+/", "/v1/approvals/{id}/", c["path"]),
            who[c["key"]],
        )
        for c in calls
    ]
    assert shape[0] == ("GET", "/readyz", "-")
    approve = [s for s in shape if s[1] == "/v1/approvals/{id}/approve"]
    assert approve == [
        ("POST", "/v1/approvals/{id}/approve", "agent"),
        ("POST", "/v1/approvals/{id}/approve", "reviewer"),
    ]
    refunds = [c for c in calls if c["body"] and c["body"]["tool"] == "refund.create"]
    assert [c["body"]["arguments"]["amount_minor"] for c in refunds] == [
        4000,
        6000,
        1000,
        18000,
        4000,
    ]
    # Step 7 replays step 1: the same Idempotency-Key and the same body.
    assert (refunds[4]["idem"], refunds[4]["body"]) == (refunds[0]["idem"], refunds[0]["body"])
    assert len({c["idem"] for c in calls if c["idem"]}) == len([c for c in calls if c["idem"]]) - 1
    assert all(
        re.fullmatch(r"showcase-0a1b2c3d-[a-z0-9-]{1,40}", c["idem"]) for c in calls if c["idem"]
    )


def test_compose_calls(capsys: pytest.CaptureFixture[str]) -> None:
    run = _run(capsys)
    commands = [c[5:] for c in run.stack.commands]
    assert commands[:2] == [
        [
            "run", "--rm", "-T", "--no-deps", "migrate", "python", "-m",
            "agentguard.cli.keys", "issue", "--tenant", "acme", "--agent", "support-bot",
        ],
        [
            "run", "--rm", "-T", "--no-deps", "migrate", "python", "-m",
            "agentguard.cli.keys", "issue", "--tenant", "acme", "--reviewer", "reviewer-alice",
        ],
    ]  # fmt: skip
    assert len(commands) == 3
    trace = commands[2]
    assert trace[:9] == [
        "run", "--rm", "-T", "--no-deps", "migrate",
        "python", "-m", "agentguard.cli.audit", "trace",
    ]  # fmt: skip
    approved = next(r for r in run.stack.requests.values() if r.get("amount") == 6000)
    assert trace[9:] == ["--tenant", "acme", "--request", approved["id"]]
    # Never up, down, stop or a volume: the owner's stack is used as it is.
    assert not any(c[0] in ("up", "down", "stop", "start", "rm") for c in commands)


def test_every_line_fits_120_columns(capsys: pytest.CaptureFixture[str]) -> None:
    for isatty in (False, True):
        run = _run(capsys, isatty=isatty)
        for line in run.out:
            assert len(_ANSI.sub("", line)) <= 120, line


def test_the_seeded_order_ids_are_shown_as_labels(capsys: pytest.CaptureFixture[str]) -> None:
    run = _run(capsys)
    showcase = _showcase()
    for label in (
        showcase.ALLOW_ORDER_LABEL,
        showcase.APPROVAL_ORDER_LABEL,
        showcase.OUT_OF_SCOPE_ORDER_LABEL,
    ):
        assert str(showcase.seed_id(label)) not in run.stdout
    assert '"order_id":"<order-4>"' in run.stdout
    assert '"amount_minor":18000' in run.stdout


# --- mismatches ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("stack", "step", "name", "reason"),
    [
        ({"ready": False}, 0, "setup", "NOT_READY"),
        ({"keys_output": "not-a-key\n"}, 0, "setup", "NO_KEY"),
        ({"refunded_before": 1000}, 0, "setup", "STACK_NOT_FRESH"),
        ({"approval_not_listed": True}, 2, "approval_needed", "NOT_LISTED"),
        ({"agent_can_approve": True}, 3, "agent_cannot_approve", "STATUS"),
        ({"ignore_scope": True}, 5, "out_of_scope", "STATE"),
        ({"per_request_limit": True}, 6, "cumulative_limit", "STATE"),
        ({"replay_refunds_again": True}, 7, "idempotent_replay", "REFUNDED"),
        ({"audit_exit": 3}, 8, "audit_trace", "EXIT_CODE"),
        ({"audit_violations": ["FINAL_STATE_MISMATCH"]}, 8, "audit_trace", "VIOLATIONS"),
    ],
)
def test_a_mismatch_exits_1_with_the_steps_line(
    stack: dict[str, Any],
    step: int,
    name: str,
    reason: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    run = _run(capsys, **stack)
    assert run.code == 1
    assert run.out[-1] == _fail_line(step, name, reason)
    assert sum(line.startswith("showcase: FAIL") for line in run.out) == 1
    assert not any(line.startswith("Done:") for line in run.out)
    titles = [line[:5] for line in run.out if re.match(r"\[\d/8\] ", line)]
    assert titles == [f"[{n}/8]" for n in range(1, step + 1)]  # nothing after it ran


def test_a_wrong_state_is_noticed_at_its_step(capsys: pytest.CaptureFixture[str]) -> None:
    """A gateway that reports an approval-band refund as executed: step 2 sees the
    wrong state and stops there."""

    class Generous(FakeStack):
        def _post_action(self, idempotency_key: str, body: Mapping[str, Any]) -> tuple[int, Any]:
            status, document = super()._post_action(idempotency_key, body)
            if document.get("state") == "PENDING_APPROVAL":
                document = {**document, "state": "SUCCEEDED"}
            return status, document

    clock = Clock()
    fake = Generous(clock)
    code = _showcase().main(
        ["--docker", "sudo docker", "--pause", "0"],
        runner=fake.run,
        http=fake.http,
        monotonic=clock.monotonic,
        sleep=clock.sleep,
        isatty=lambda: False,
    )
    out = capsys.readouterr().out.splitlines()
    assert code == 1
    assert out[-1] == _fail_line(2, "approval_needed", "STATE")


# --- secrets ------------------------------------------------------------------------------


def test_no_key_is_ever_printed_written_or_passed(capsys: pytest.CaptureFixture[str]) -> None:
    runs = [
        _run(capsys, argv=["--docker", "sudo docker", "--pause", "0", "--cast", "x.cast"]),
        _run(capsys, isatty=True),
        _run(capsys, agent_can_approve=True),
        _run(capsys, audit_exit=3),
    ]
    for run in runs:
        for text in (run.stdout, run.stderr, *run.written.values()):
            assert MARKER not in text
            assert AGENT_KEY not in text and REVIEWER_KEY not in text
        for argv in run.stack.commands:
            assert all(MARKER not in arg for arg in argv)
    assert runs[0].written, "the passing run wrote its cast"
    assert "<agent key>" in runs[0].stdout and "<reviewer key>" in runs[0].stdout


def test_a_malformed_key_is_never_echoed(capsys: pytest.CaptureFixture[str]) -> None:
    run = _run(capsys, keys_output=f"not-a-key-{MARKER}\n")
    assert run.code == 1
    assert MARKER not in run.stdout and MARKER not in run.stderr


def test_the_output_guard_redacts_a_held_key() -> None:
    showcase = _showcase()
    printed: list[str] = []
    screen = showcase.Screen(
        stdout=printed.append, color=False, cast_color=False, monotonic=lambda: 0.0
    )
    screen.secrets.append(showcase.Secret(AGENT_KEY))
    screen.line(("plain", f"x {AGENT_KEY} y"))
    assert MARKER not in printed[0] and "[REDACTED]" in printed[0]
    assert MARKER not in "".join(text for _, text in screen.events)


def test_a_key_never_shows_in_its_repr() -> None:
    secret = _showcase().Secret(AGENT_KEY)
    assert MARKER not in repr(secret) and MARKER not in str(secret)
    assert MARKER not in repr([secret])


# --- color and pause ----------------------------------------------------------------------


def test_color_only_on_a_tty_and_never_with_no_color(capsys: pytest.CaptureFixture[str]) -> None:
    assert "\x1b[" not in _run(capsys, isatty=False).stdout
    assert "\x1b[" in _run(capsys, isatty=True).stdout
    no_color = ["--docker", "sudo docker", "--pause", "0", "--no-color"]
    assert "\x1b[" not in _run(capsys, argv=no_color, isatty=True).stdout

    # The same text either way (the fake's ids are random).
    def same(text: str) -> str:
        text = re.sub(r"[0-9a-f]{8}-[0-9a-f-]{27}", "<id>", _ANSI.sub("", text))
        return re.sub(r"[0-9a-f]{8}…", "<id>", text)

    assert same(_run(capsys, isatty=True).stdout) == same(_run(capsys, isatty=False).stdout)


def test_pause_0_never_sleeps(capsys: pytest.CaptureFixture[str]) -> None:
    assert _run(capsys).clock.sleeps == []


def test_the_pause_comes_before_each_step(capsys: pytest.CaptureFixture[str]) -> None:
    run = _run(capsys, argv=["--docker", "sudo docker", "--pause", "2"])
    assert run.code == 0
    assert run.clock.sleeps == [2.0] * 8
    default = _run(capsys, argv=["--docker", "sudo docker"])
    assert default.clock.sleeps == [1.5] * 8


# --- the asciicast ------------------------------------------------------------------------


def _cast(run: Run) -> tuple[dict[str, Any], list[list[Any]]]:
    [text] = run.written.values()
    header, *events = (json.loads(line) for line in text.splitlines())
    return header, events


def test_the_cast_is_the_output_in_asciicast_v2(capsys: pytest.CaptureFixture[str]) -> None:
    run = _run(capsys, argv=["--docker", "sudo docker", "--pause", "1", "--cast", "s.cast"])
    assert run.code == 0
    assert list(run.written) == [Path("s.cast")]
    header, events = _cast(run)
    assert header == {
        "version": 2,
        "width": 120,
        "height": 40,
        "title": "AgentGuard showcase",
        "env": {"TERM": "xterm-256color", "SHELL": "/bin/bash"},
    }
    assert all(len(e) == 3 and e[1] == "o" and isinstance(e[2], str) for e in events)
    times = [e[0] for e in events]
    assert times == sorted(times) and times[0] >= 0 and times[-1] >= 8  # real pauses
    text = "".join(e[2] for e in events)
    assert "\x1b[" in text  # colored for the GIF even without a TTY
    assert _ANSI.sub("", text).replace("\r\n", "\n") == run.stdout


def test_the_cast_has_no_color_with_no_color(capsys: pytest.CaptureFixture[str]) -> None:
    argv = ["--docker", "sudo docker", "--pause", "0", "--no-color", "--cast", "s.cast"]
    run = _run(capsys, argv=argv)
    _, events = _cast(run)
    assert "\x1b[" not in "".join(e[2] for e in events)


def test_a_failed_run_writes_no_cast(capsys: pytest.CaptureFixture[str]) -> None:
    argv = ["--docker", "sudo docker", "--pause", "0", "--cast", "s.cast"]
    run = _run(capsys, argv=argv, agent_can_approve=True)
    assert run.code == 1
    assert run.written == {}


@pytest.mark.parametrize("existing", [True, False])
def test_the_cast_is_never_written_over_a_file_or_into_nothing(
    existing: bool, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    target = tmp_path / "s.cast" if existing else tmp_path / "missing" / "s.cast"
    if existing:
        target.write_text("kept\n", encoding="utf-8")
    run = _run(capsys, argv=["--docker", "sudo docker", "--pause", "0", "--cast", str(target)])
    assert run.code == 2
    assert run.stderr == "error: --cast must name a new file in an existing directory\n"
    assert run.stack.commands == [] and run.stack.http_calls == []
    assert run.written == {}
    if existing:
        assert target.read_text(encoding="utf-8") == "kept\n"


# --- the docker prefix --------------------------------------------------------------------


def test_the_docker_prefix_is_used_verbatim(capsys: pytest.CaptureFixture[str]) -> None:
    clock = Clock()
    fake = FakeStack(clock)
    seen: list[list[str]] = []

    def runner(argv: Sequence[str], *, timeout: float) -> Any:
        seen.append(list(argv))
        return fake.run([*DOCKER, *argv[1:]], timeout=timeout)

    code = _showcase().main(
        ["--docker", "docker", "--pause", "0"],
        runner=runner,
        http=fake.http,
        monotonic=clock.monotonic,
        sleep=clock.sleep,
        isatty=lambda: False,
    )
    capsys.readouterr()
    assert code == 0
    assert seen and all(argv[:4] == ["docker", "compose", "-f", "compose.yaml"] for argv in seen)
