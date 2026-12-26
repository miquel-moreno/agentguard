"""U (TASK-040): `scripts/console-browser` with a fake `docker`, no container and no browser.

- arguments: `--docker` is required and has no shell syntax; `--out` and `--keep`;
- refusals happen before any Docker call: a taken port, an `--out` that is not ours;
- the order: down, build, up, the host check, the accounts, the suite, the password check,
  down; `--keep` skips the last one;
- the temporary passwords (TASK-042) reach the test process, and no argument, file or output;
  a run that left one, or an API key, in a result or in a log fails;
- the requests (TASK-043) are made by scripts/console-browser-requests against a fake gateway,
  and every one that the suite asks for is there;
- the host check (DR-10) fails, with exit 3 and before the suite, on a wrong console address,
  an unreachable /healthz, or any port that is not bound to 127.0.0.1;
- the exit code: 0 only if the suite exited 0 and left its summary; every other code of the
  suite is 1, so that it cannot be read as "bad argument" or "host check";
- the script's text: the development defaults only, no swallowed status.
"""

import http.server
import importlib.machinery
import importlib.util
import json
import os
import re
import secrets
import shutil
import socket
import subprocess
import threading
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest

from agentguard.auth.keys import generate_key
from agentguard.domain.sessions import MIN_SESSION_ABSOLUTE_SECONDS, MIN_SESSION_IDLE_SECONDS
from agentguard.seed import (
    ALLOW_LIMIT_MINOR,
    APPROVAL_LIMIT_MINOR,
    SEED_NAMESPACE,
    TENANTS,
    seed_id,
)
from tests.browser.support import (
    CONSOLE_AMOUNT,
    FINISHED,
    FOR_THE_CONSOLE,
    IDLE_SECONDS,
    PEOPLE,
    WAITING_AMOUNT,
    WAITING_TOO_AMOUNT,
    read_requests,
)
from tests.browser.test_review import SCALE

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "console-browser"
BASH = shutil.which("bash") or "/bin/bash"
NO_DOCKER = "/nonexistent/docker"
LOOPBACK = [("app", "127.0.0.1", 8000), ("console", "127.0.0.1", 8002), ("db", "", 0)]

# Plays `docker compose …`: one log line per call, canned answers from files next to it.
FAKE_DOCKER = """#!/bin/bash
here="$(dirname "$0")"
echo "${*//$'\\n'/ }" >> "$here/calls.log"
cp "$3" "$here/used.env"
[ -z "${AGENTGUARD_CONSOLE_TOKEN:-}" ] || echo "inherited" >> "$here/calls.log"
case " $* " in
  *" port console 8002 "*) cat "$here/port.txt" ;;
  *" ps --format json "*) cat "$here/ps.txt" ;;
  *" up "*) exit "$(cat "$here/up.txt")" ;;
  *" logs "*) cat "$here/logs.txt" ;;
  *" agentguard.cli.keys issue "*)
    case " $* " in
      *" --tenant acme --agent "*) sed -n 1p "$here/keys.txt" ;;
      *" --tenant acme --reviewer "*) sed -n 2p "$here/keys.txt" ;;
      *" --tenant globex --agent "*) sed -n 3p "$here/keys.txt" ;;
      *) sed -n 4p "$here/keys.txt" ;;
    esac
    exit "$(cat "$here/key.txt")" ;;
  *" agentguard.cli.revoke "*) echo "what was revoked"; exit "$(cat "$here/revoke.txt")" ;;
  *" run --rm -T console-admin "*)
    case " $* " in
      *" --login browser-es "*) cat "$here/password-es.txt" ;;
      *" --login browser-en "*) cat "$here/password-en.txt" ;;
    esac
    echo "a message of the CLI" >&2
    exit "$(cat "$here/account.txt")" ;;
  *" run --rm "*)
    for word in "$@"; do
      case "$word" in
        *:/out) out="${word%:/out}" ;;
        AGENTGUARD_BROWSER_REQUESTS=*) echo "${word#*=}" >"$here/requests.txt" ;;
      esac
    done
    while [ "$1" != browser ] || [ "$2" != sh ]; do shift; done
    shift
    [ "$5" = pytest ] || exit 99
    # The container's command, as far as the suite: show what its process would be given.
    "$1" "$2" "$3" "$4" sh -c 'printenv AGENTGUARD_BROWSER_PASSWORD_ES \\
      AGENTGUARD_BROWSER_PASSWORD_EN; wc -c' >"$here/received.txt"
    cp "$here"/results/* "$out/" 2>/dev/null
    ln -s /etc/hostname "$out/link.png"
    exit "$(cat "$here/suite.txt")" ;;
esac
exit 0
"""


def _proc(argv: list[str], cwd: Path, **extra: str) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(cwd),
        "TMPDIR": str(cwd),
        **extra,
    }
    return subprocess.run(  # noqa: S603 - fixed executable, test-made arguments
        argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=60, check=False
    )


def _bash(cwd: Path, snippet: str, *args: str) -> subprocess.CompletedProcess[str]:
    """Source the script, then run `snippet` with `args` as $1…"""
    return _proc([BASH, "-c", f'source "$0"; {snippet}', str(SCRIPT), *args], cwd)


# --- arguments ----------------------------------------------------------------------------

_SHOW = 'parse_args "$@"; printf "%s\\n" "$OUT" "$KEEP" "${DOCKER_CMD[@]}"'


def test_sourcing_runs_nothing(tmp_path: Path) -> None:
    result = _bash(tmp_path, "type -t main parse_args host_check cleanup")
    assert (result.returncode, result.stdout.split()) == (0, ["function"] * 4)


def test_defaults_and_options(tmp_path: Path) -> None:
    result = _bash(tmp_path, _SHOW, "--docker", "sudo docker")
    assert result.stdout.splitlines() == ["browser-out", "0", "sudo", "docker"]
    result = _bash(tmp_path, _SHOW, "--keep", "--out", "x/y", "--docker", "docker")
    assert result.stdout.splitlines() == ["x/y", "1", "docker"]


@pytest.mark.parametrize(
    "args",
    [
        (),
        ("--keep",),
        ("--docker",),
        ("--docker", ""),
        ("--docker", "docker; id"),
        ("--docker", "$(id)"),
        ("--docker", "docker", "--bogus"),
        ("--docker", "docker", "--out"),
        ("--docker", "docker", "--out", ""),
        ("--docker", "docker", "--out", "--keep"),
    ],
)
def test_a_bad_argument_exits_2(tmp_path: Path, args: tuple[str, ...]) -> None:
    assert _bash(tmp_path, 'parse_args "$@"', *args).returncode == 2
    assert _proc([BASH, str(SCRIPT), *args], tmp_path).returncode == 2
    assert list(tmp_path.iterdir()) == []


# --- refusals before Docker ---------------------------------------------------------------


def test_port_in_use_sees_a_listener(tmp_path: Path) -> None:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = str(listener.getsockname()[1])
        assert _bash(tmp_path, 'port_in_use "$1"', port).returncode == 0
    assert _bash(tmp_path, 'port_in_use "$1"', port).returncode == 1


@pytest.mark.parametrize("taken", ["8000", "8002"])
def test_a_taken_port_is_refused(tmp_path: Path, taken: str) -> None:
    snippet = 'taken="$1"; shift; port_in_use() { [[ "$1" == "$taken" ]]; }; main "$@"'
    result = _bash(tmp_path, snippet, taken, "--docker", NO_DOCKER)
    assert result.returncode == 2
    assert "stop the running stack first" in result.stderr
    assert list(tmp_path.iterdir()) == []  # an earlier run's results would be untouched


def test_a_folder_that_is_not_ours_is_refused_and_untouched(tmp_path: Path) -> None:
    mine = tmp_path / "pictures"
    mine.mkdir()
    (mine / "holiday.png").write_text("x", encoding="utf-8")
    snippet = 'port_in_use() { return 1; }; main "$@"'
    result = _bash(tmp_path, snippet, "--docker", NO_DOCKER, "--out", "pictures")
    assert result.returncode == 2
    assert "was not created by this script" in result.stderr
    assert [path.name for path in mine.iterdir()] == ["holiday.png"]
    (tmp_path / "file").write_text("x", encoding="utf-8")
    assert _bash(tmp_path, snippet, "--docker", NO_DOCKER, "--out", "file").returncode == 2


# --- whole runs with a fake docker --------------------------------------------------------


class _Gateway(http.server.ThreadingHTTPServer):
    """/healthz, and the gateway's public API as far as the requests script uses it."""

    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), _Answers)
        self.approvals: list[dict[str, Any]] = []
        self.seen: list[tuple[str, str, str]] = []  # (key, method, path)
        self.keys: list[str] = []  # acme's agent and reviewer, then globex's
        self.executor_is_away = lambda: False
        self.broken: str | None = None  # a path that answers 500


class _Answers(http.server.BaseHTTPRequestHandler):
    server: _Gateway

    def _send(self, status: int, document: object = None) -> None:
        body = b"" if document is None else json.dumps(document).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _tenant(self, kind: int) -> int | None:
        """0 (acme) or 1 (globex), if the key is of this kind: 0 an agent, 1 a reviewer."""
        key = self.headers.get("Authorization", "").removeprefix("Bearer ")
        self.server.seen.append((key, self.command, self.path))
        mine = self.server.keys[kind::2]
        return mine.index(key) if key in mine else None

    def do_GET(self) -> None:
        if self.path != "/v1/approvals?limit=50":
            self._send(200 if self.path == "/healthz" else 503)
            return
        tenant = self._tenant(1)
        items = [a for a in self.server.approvals if a["tenant"] == tenant]
        self._send(401 if tenant is None else 200, {"items": items, "next_cursor": None})

    def do_POST(self) -> None:
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path == self.server.broken:
            self._send(500)
        elif self.path == "/v1/actions":
            self._act(json.loads(body))
        else:
            self._decide(*self.path.removeprefix("/v1/approvals/").split("/"))

    def _act(self, body: dict[str, Any]) -> None:
        tenant = self._tenant(0)
        if tenant is None or not self.headers.get("Idempotency-Key"):
            self._send(401)
            return
        arguments, request_id = body["arguments"], str(uuid.uuid4())
        if arguments["amount_minor"] == 4000:
            self._send(201, {"id": request_id, "state": "SUCCEEDED"})
            return
        self.server.approvals.append(
            {
                "id": str(uuid.uuid4()),
                "tenant": tenant,
                "request": {"id": request_id, "arguments": arguments},
            }
        )
        self._send(201, {"id": request_id, "state": "PENDING_APPROVAL"})

    def _decide(self, approval_id: str, verdict: str) -> None:
        tenant = self._tenant(1)
        [found] = [a for a in self.server.approvals if a["id"] == approval_id]
        assert found["tenant"] == tenant
        small_orders = {str(seed_id(f"{slug}/order-1")) for slug in ("acme", "globex")}
        if verdict == "reject":
            state = "REJECTED"
        elif self.server.executor_is_away():
            state = "UNKNOWN"
        elif found["request"]["arguments"]["order_id"] in small_orders:
            state = "FAILED"
        else:
            state = "SUCCEEDED"
        self._send(200, {"approval_id": approval_id, "state": state})

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def gateway() -> Iterator[_Gateway]:
    server = _Gateway()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield server
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _ps(published: list[tuple[str, str, int]], *, as_array: bool = False) -> str:
    rows = [
        {"Service": name, "Publishers": [{"URL": host, "TargetPort": port, "PublishedPort": port}]}
        for name, host, port in published
    ]
    return json.dumps(rows) if as_array else "\n".join(json.dumps(row) for row in rows) + "\n"


@dataclass
class Stack:
    """The fake docker's folder and its answers."""

    root: Path
    health: str
    gateway: _Gateway
    key: int = 0
    revoke: int = 0
    port: str = "127.0.0.1:8002\n"
    ps: str = _ps(LOOPBACK)
    up: int = 0
    account: int = 0
    suite: int = 0
    summary: bool = True
    # Made for each test, shaped like the CLI's temporary passwords.
    password_es: str = field(default_factory=lambda: secrets.token_urlsafe(18))
    password_en: str = field(default_factory=lambda: secrets.token_urlsafe(18))
    keys: list[str] = field(default_factory=lambda: [generate_key().value for _ in range(4)])
    logs: str = "console-1 | INFO agentguard.access access method=GET\n"
    result: str = "image"  # what the suite leaves in its screenshot

    def run(self, *args: str, path: str = "/healthz") -> subprocess.CompletedProcess[str]:
        tools = self.root / "tools"
        (tools / "results").mkdir(parents=True, exist_ok=True)
        (tools / "calls.log").write_text("", encoding="utf-8")
        for name, text in (
            ("port.txt", self.port),
            ("ps.txt", self.ps),
            ("up.txt", str(self.up)),
            ("suite.txt", str(self.suite)),
            ("account.txt", str(self.account)),
            ("keys.txt", "".join(f"{key}\n" for key in self.keys)),
            ("key.txt", str(self.key)),
            ("revoke.txt", str(self.revoke)),
            ("password-es.txt", self.password_es + "\n"),
            ("password-en.txt", self.password_en + "\n"),
            ("logs.txt", self.logs),
            ("results/sign-in-es-light-390.png", self.result),
        ):
            (tools / name).write_text(text, encoding="utf-8")
        if self.summary:
            (tools / "results" / "summary.json").write_text("{}", encoding="utf-8")
        docker = tools / "docker"
        docker.write_text(FAKE_DOCKER, encoding="utf-8")
        docker.chmod(0o755)
        self.gateway.keys = self.keys
        self.gateway.executor_is_away = lambda: self.calls()[-1] == "stop executor"
        snippet = (
            'HEALTH_URL="$1"; GATEWAY_URL="$2"; shift 2; '
            "export AGENTGUARD_CONSOLE_TOKEN=from-the-shell; "
            'port_in_use() { return 1; }; main "$@"'
        )
        here = f"http://127.0.0.1:{self.gateway.server_address[1]}"
        return _bash(self.root, snippet, self.health + path, here, "--docker", str(docker), *args)

    def calls(self) -> list[str]:
        """The Compose commands, without the fixed prefix (checked here)."""
        found = []
        for line in (self.root / "tools" / "calls.log").read_text(encoding="utf-8").splitlines():
            prefix, separator, command = line.partition(" --profile browser --profile tools ")
            assert separator, line  # also fails on "inherited": a variable of the shell leaked
            assert prefix.startswith("compose --env-file ")
            assert prefix.endswith("/sessions.env -f compose.yaml -p agentguard-browser")
            command = re.sub(r"--request [0-9a-f-]{36} ", "--request ID ", command)
            found.append(command.split(" -v /")[0])
        return found

    def received_requests(self) -> str:
        """What the suite is given about the requests."""
        return (self.root / "tools" / "requests.txt").read_text(encoding="utf-8").strip()

    def out(self, folder: str = "browser-out") -> set[str]:
        return {path.name for path in (self.root / folder).iterdir()}


DOWN = "down -v --remove-orphans"
START = [
    DOWN,
    "build migrate executor app console console-admin browser",
    "up -d --wait --wait-timeout 180 console",
]
HOST = ["port console 8002", "ps --format json"]
CREATE = "run --rm -T console-admin python -m agentguard.cli.accounts create"
ACCOUNTS = [
    f"{CREATE} --tenant acme --reviewer reviewer-alice --login browser-es "
    "--operator console-browser",
    f"{CREATE} --tenant globex --reviewer reviewer-carol --login browser-en "
    "--operator console-browser",
]
TOOL = "run --rm -T --no-deps migrate python -m agentguard.cli"
KEYS = [
    f"{TOOL}.keys issue --tenant acme --agent support-bot",
    f"{TOOL}.keys issue --tenant acme --reviewer reviewer-bob",
    f"{TOOL}.keys issue --tenant globex --agent support-bot",
    f"{TOOL}.keys issue --tenant globex --reviewer reviewer-dave",
]
REVOKE = [
    f"{TOOL}.revoke action --tenant {tenant} --request ID --reason-code CUSTOMER_REQUEST "
    "--operator console-browser"
    for tenant in ("acme", "globex")
]
REQUESTS = [*KEYS, *REVOKE, "stop executor", "start executor"]
LOGS = "logs --no-color migrate executor app console"  # never db
SUITE = [*ACCOUNTS, *REQUESTS, "run --rm -T", LOGS]


@pytest.fixture
def stack(tmp_path: Path, gateway: _Gateway) -> Stack:
    return Stack(tmp_path, f"http://127.0.0.1:{gateway.server_address[1]}", gateway)


def test_a_whole_run(stack: Stack) -> None:
    result = stack.run()
    assert result.returncode == 0, result.stderr
    assert stack.calls() == [*START, *HOST, *SUITE, DOWN]
    # The link made inside the container is not followed and not copied.
    assert stack.out() == {
        *(".console-browser", "host-check.json", "summary.json", "sign-in-es-light-390.png"),
    }
    check = json.loads((stack.root / "browser-out" / "host-check.json").read_text("utf-8"))
    assert check["result"] == "PASS"
    assert (check["console_port"], check["healthz"]) == ("127.0.0.1:8002", 200)
    assert check["published"] == ["app 127.0.0.1:8000", "console 127.0.0.1:8002"]
    # Nothing is left in the temporary folder.
    assert {path.name for path in stack.root.iterdir()} == {"tools", "browser-out"}


def test_the_passwords_reach_the_test_process_and_nothing_else(stack: Stack) -> None:
    result = stack.run()
    tools = stack.root / "tools"
    received = (tools / "received.txt").read_text(encoding="utf-8").split()
    given = received == [stack.password_es, stack.password_en, "0"]  # its input: closed
    assert given
    shown = result.stdout + result.stderr + (tools / "calls.log").read_text(encoding="utf-8")
    shown += (tools / "used.env").read_text(encoding="utf-8")
    shown += "".join(
        path.read_text(encoding="utf-8") for path in (stack.root / "browser-out").iterdir()
    )
    hidden = not any(s in shown for s in (stack.password_es, stack.password_en, *stack.keys))
    assert hidden


# --- the requests that the suite looks at (TASK-043) --------------------------------------


def test_the_requests_are_made_through_the_gateways_api(stack: Stack) -> None:
    result = stack.run()
    assert result.returncode == 0, result.stderr
    found = read_requests(stack.received_requests())
    names = {"waiting", "waiting_too", *FINISHED, *FOR_THE_CONSOLE}
    assert {language: set(ids) for language, ids in found.items()} == {"es": names, "en": names}
    by_id = {approval["id"]: approval for approval in stack.gateway.approvals}
    assert len(by_id) == 2 * len(names)
    for tenant, (language, slug) in enumerate((("es", "acme"), ("en", "globex"))):
        mine = [by_id[found[language][name]] for name in sorted(names)]
        assert {approval["tenant"] for approval in mine} == {tenant}
        orders = {str(seed_id(f"{slug}/order-{n}")) for n in range(1, 5)}
        assert {approval["request"]["arguments"]["order_id"] for approval in mine} == orders
    # An agent asks and a reviewer decides: each key is used for its own routes only.
    used = {(stack.keys.index(key) % 2, path) for key, _, path in stack.gateway.seen}
    assert {path for kind, path in used if kind == 0} == {"/v1/actions"}
    assert "/v1/actions" not in {path for kind, path in used if kind == 1}


def test_the_amounts_are_in_the_bands_of_the_demo_policy() -> None:
    """Each request that waits is above the automatic limit and within a person's, counted as
    T1 counts: with what is refunded or reserved on the order."""
    module = _requests_script()
    assert module.SEED_NAMESPACE == SEED_NAMESPACE
    assert [(name, amount) for name, _, amount in module.WAITING] == [
        ("waiting", WAITING_AMOUNT),
        ("waiting_too", WAITING_TOO_AMOUNT),
    ]
    assert SCALE == APPROVAL_LIMIT_MINOR
    order_4 = module.AUTOMATIC_AMOUNT
    assert order_4 <= ALLOW_LIMIT_MINOR
    for _, order, amount in (*module.WAITING, module.UNKNOWN):
        assert order == "order-4"
        order_4 += amount
        assert ALLOW_LIMIT_MINOR < order_4 <= APPROVAL_LIMIT_MINOR
    others = (module.REJECTED, module.REVOKED, module.REFUNDED, module.NOT_CARRIED_OUT)
    totals = {order.key: order.total_minor for tenant in TENANTS for order in tenant.orders}
    for _, order, amount in others:
        assert ALLOW_LIMIT_MINOR < amount <= APPROVAL_LIMIT_MINOR
        assert (amount > totals[order]) == (order == module.NOT_CARRIED_OUT[1])
    # TASK-044: what the console's decision tests decide, counted as T1 counts on each order
    # when they are made (after everything above; only `revoked` is still in flight).
    assert [name for name, _, _ in module.FOR_THE_CONSOLE] == list(FOR_THE_CONSOLE)
    in_flight = {"order-1": 0, "order-2": module.REFUNDED[2], "order-3": module.REVOKED[2]}
    for name, order, amount in module.FOR_THE_CONSOLE:
        assert amount == CONSOLE_AMOUNT
        in_flight[order] += amount
        assert amount > ALLOW_LIMIT_MINOR and in_flight[order] <= APPROVAL_LIMIT_MINOR, name
    # The two approvals that must refund fit in their order; `double` need not.
    approved = sum(a for n, o, a in module.FOR_THE_CONSOLE if n.startswith("approve"))
    assert approved <= totals["order-3"]
    assert {person.reviewer for person in PEOPLE.values()}.isdisjoint(
        {"reviewer-bob", "reviewer-dave"}
    )
    assert [language for language, _ in module.TENANTS] == list(PEOPLE)


def _requests_script() -> ModuleType:
    path = SCRIPT.with_name("console-browser-requests")
    loader = importlib.machinery.SourceFileLoader("console_browser_requests", str(path))
    spec = importlib.util.spec_from_loader("console_browser_requests", loader)
    assert spec is not None
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


@pytest.mark.parametrize(
    ("change", "said"),
    [
        ({"key": 1}, ""),
        ({"keys": ["not-a-key"] * 4}, "the key command did not print a key"),
        ({"revoke": 4}, ""),
    ],
)
def test_requests_that_cannot_be_made_exit_2(
    stack: Stack, change: dict[str, Any], said: str
) -> None:
    for name, value in change.items():
        setattr(stack, name, value)
    result = stack.run()
    assert result.returncode == 2
    assert said in result.stderr
    assert "the test requests could not be made" in result.stderr
    assert "run --rm -T" not in stack.calls() and stack.calls()[-1] == DOWN


def test_an_answer_that_is_not_the_expected_one_names_the_step_only(stack: Stack) -> None:
    stack.gateway.broken = "/v1/actions"
    result = stack.run()
    assert result.returncode == 2
    assert "failed: acme: ask for automatic" in result.stderr
    hidden = not any(key in result.stdout + result.stderr for key in stack.keys)
    assert hidden


@pytest.mark.parametrize("place", ["result", "logs"])
@pytest.mark.parametrize("which", range(4))
def test_a_key_that_was_written_anywhere_fails_the_run(
    stack: Stack, place: str, which: int
) -> None:
    setattr(stack, place, f"agentguard.access {stack.keys[which]} x")
    result = stack.run()
    assert result.returncode == 1 and "FAIL (password check)" in result.stderr
    hidden = stack.keys[which] not in result.stdout + result.stderr
    assert hidden


def test_the_stack_has_short_sessions_and_the_defaults_otherwise(stack: Stack) -> None:
    stack.run()
    lines = (stack.root / "tools" / "used.env").read_text(encoding="utf-8").splitlines()
    settings = dict(line.split("=") for line in lines)
    assert settings == {
        "AGENTGUARD_CONSOLE_SESSION_IDLE_SECONDS": str(MIN_SESSION_IDLE_SECONDS),
        "AGENTGUARD_CONSOLE_SESSION_ABSOLUTE_SECONDS": str(MIN_SESSION_ABSOLUTE_SECONDS),
    }
    assert IDLE_SECONDS == MIN_SESSION_IDLE_SECONDS  # what the suite waits for


def test_the_accounts_are_the_suites(stack: Stack) -> None:
    stack.run()
    for command, person in zip(
        stack.calls()[len(START) + len(HOST) :][:2], PEOPLE.values(), strict=True
    ):
        assert f"--reviewer {person.reviewer} --login {person.login} " in command


@pytest.mark.parametrize(("account", "printed"), [(1, None), (0, ""), (0, "two\nlines-of-text")])
def test_an_account_that_cannot_be_made_exits_2(
    stack: Stack, account: int, printed: str | None
) -> None:
    stack.account = account
    stack.password_es = stack.password_es if printed is None else printed
    result = stack.run()
    assert result.returncode == 2
    assert "the test accounts could not be made" in result.stderr
    assert "--rm -T -v" not in " ".join(stack.calls()) and stack.calls()[-1] == DOWN


@pytest.mark.parametrize("place", ["result", "logs"])
@pytest.mark.parametrize("whose", ["password_es", "password_en"])
def test_a_password_that_was_written_anywhere_fails_the_run(
    stack: Stack, place: str, whose: str
) -> None:
    password = getattr(stack, whose)
    setattr(stack, place, f"agentguard.access {password} x")
    result = stack.run()
    assert result.returncode == 1
    assert "FAIL (password check)" in result.stderr
    assert stack.out() == {".console-browser", "host-check.json"}  # nothing is copied
    hidden = password not in result.stdout + result.stderr
    assert hidden


def test_logs_that_cannot_be_read_are_no_pass(stack: Stack) -> None:
    stack.logs = ""
    assert stack.run().returncode == 1


def test_both_shapes_of_compose_ps(stack: Stack) -> None:
    stack.ps = _ps(LOOPBACK, as_array=True)
    assert stack.run().returncode == 0


def test_keep_leaves_the_stack_and_says_how_to_remove_it(stack: Stack) -> None:
    result = stack.run("--keep")
    assert result.returncode == 0
    assert stack.calls() == [*START, *HOST, *SUITE]
    assert "-p agentguard-browser --profile browser down -v" in result.stdout


def test_a_second_run_replaces_the_results(stack: Stack) -> None:
    assert stack.run("--out", "mine").returncode == 0
    (stack.root / "mine" / "old.png").write_text("x", encoding="utf-8")
    stack.summary = False
    (stack.root / "tools" / "results" / "summary.json").unlink()
    assert stack.run("--out", "mine").returncode == 1  # exit 0 without a summary is no pass
    assert stack.out("mine") == {".console-browser", "host-check.json", "sign-in-es-light-390.png"}


@pytest.mark.parametrize("suite", [1, 2, 3, 4, 5, 125, 137])
def test_a_failing_suite_exits_1_keeps_the_results_and_tears_down(stack: Stack, suite: int) -> None:
    stack.suite = suite
    result = stack.run()
    assert result.returncode == 1
    assert f"the suite exited {suite}" in result.stderr
    assert "summary.json" in stack.out()
    assert stack.calls()[-1] == DOWN


def test_a_stack_that_does_not_start_exits_2(stack: Stack) -> None:
    stack.up = 1
    assert stack.run().returncode == 2
    assert stack.calls() == [
        *START,
        "logs --no-color --tail 50 migrate executor app console",  # never db
        DOWN,
    ]


@pytest.mark.parametrize(
    ("change", "failed"),
    [
        ({"port": "0.0.0.0:8002\n"}, "console_port_is_loopback"),
        ({"port": "127.0.0.1:8003\n"}, "console_port_is_loopback"),
        ({"port": ""}, "console_port_is_loopback"),
        (
            {"ps": _ps([*LOOPBACK, ("console", "::", 8002)])},
            "every_published_port_is_loopback",
        ),
        (
            {"ps": _ps([*LOOPBACK, ("db", "0.0.0.0", 5432)])},  # noqa: S104 - the refused value
            "every_published_port_is_loopback",
        ),
        ({"ps": ""}, "every_published_port_is_loopback"),  # nothing seen is not a pass
        ({"ps": "not json"}, "every_published_port_is_loopback"),
    ],
)
def test_a_failed_host_check_exits_3_before_the_suite(
    stack: Stack, change: dict[str, str], failed: str
) -> None:
    for name, value in change.items():
        setattr(stack, name, value)
    result = stack.run()
    assert result.returncode == 3
    assert stack.calls() == [*START, *HOST, DOWN]
    check = json.loads((stack.root / "browser-out" / "host-check.json").read_text("utf-8"))
    assert check["result"] == "FAIL"
    assert [name for name, passed in check["checks"].items() if not passed] == [failed]


def test_an_unreachable_or_failing_healthz_exits_3(stack: Stack) -> None:
    assert stack.run(path="/other").returncode == 3  # answers 503
    stack.health = "http://127.0.0.1:1"
    assert stack.run().returncode == 3
    check = json.loads((stack.root / "browser-out" / "host-check.json").read_text("utf-8"))
    assert check["checks"]["healthz_from_the_host"] is False


# --- the script's text --------------------------------------------------------------------


def test_the_text() -> None:
    lines = SCRIPT.read_text(encoding="utf-8").splitlines()
    code = "\n".join(line for line in lines if not line.lstrip().startswith("#"))
    assert "set -euo pipefail" in code
    assert 'HEALTH_URL="http://127.0.0.1:8002/healthz"' in code
    assert "trap cleanup EXIT" in code
    # The only tolerated failure: printing the logs of a stack that has already failed.
    tolerated = [line.strip() for line in code.splitlines() if "|| true" in line]
    assert len(tolerated) == 1 and tolerated[0].startswith("compose logs ")
    for forbidden in (".env.demo", "compose.demo.yaml", "printenv", "set -x", "--env-file .env"):
        assert forbidden not in code, forbidden
