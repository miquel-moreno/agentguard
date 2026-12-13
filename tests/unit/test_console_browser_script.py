"""U (TASK-040): `scripts/console-browser` with a fake `docker`, no container and no browser.

- arguments: `--docker` is required and has no shell syntax; `--out` and `--keep`;
- refusals happen before any Docker call: a taken port, an `--out` that is not ours;
- the order: down, build, up, the host check, the accounts, the suite, the password check,
  down; `--keep` skips the last one;
- the temporary passwords (TASK-042) reach the test process, and no argument, file or output;
  a run that left one in a result or in a log fails;
- the host check (DR-10) fails, with exit 3 and before the suite, on a wrong console address,
  an unreachable /healthz, or any port that is not bound to 127.0.0.1;
- the exit code: 0 only if the suite exited 0 and left its summary; every other code of the
  suite is 1, so that it cannot be read as "bad argument" or "host check";
- the script's text: the development defaults only, no swallowed status.
"""

import http.server
import json
import os
import secrets
import shutil
import socket
import subprocess
import threading
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

import pytest

from agentguard.domain.sessions import MIN_SESSION_ABSOLUTE_SECONDS, MIN_SESSION_IDLE_SECONDS
from tests.browser.support import IDLE_SECONDS, PEOPLE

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
  *" run --rm -T console-admin "*)
    case " $* " in
      *" --login browser-es "*) cat "$here/password-es.txt" ;;
      *" --login browser-en "*) cat "$here/password-en.txt" ;;
    esac
    echo "a message of the CLI" >&2
    exit "$(cat "$here/account.txt")" ;;
  *" run --rm "*)
    for word in "$@"; do
      case "$word" in *:/out) out="${word%:/out}" ;; esac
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


class _Health(http.server.BaseHTTPRequestHandler):
    def do_GET(self) -> None:
        self.send_response(200 if self.path == "/healthz" else 503)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, format: str, *args: object) -> None:
        pass


@pytest.fixture
def health() -> Iterator[str]:
    server = http.server.HTTPServer(("127.0.0.1", 0), _Health)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_address[1]}"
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
    port: str = "127.0.0.1:8002\n"
    ps: str = _ps(LOOPBACK)
    up: int = 0
    account: int = 0
    suite: int = 0
    summary: bool = True
    # Made for each test, shaped like the CLI's temporary passwords.
    password_es: str = field(default_factory=lambda: secrets.token_urlsafe(18))
    password_en: str = field(default_factory=lambda: secrets.token_urlsafe(18))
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
        snippet = (
            'HEALTH_URL="$1"; shift; export AGENTGUARD_CONSOLE_TOKEN=from-the-shell; '
            'port_in_use() { return 1; }; main "$@"'
        )
        return _bash(self.root, snippet, self.health + path, "--docker", str(docker), *args)

    def calls(self) -> list[str]:
        """The Compose commands, without the fixed prefix (checked here)."""
        found = []
        for line in (self.root / "tools" / "calls.log").read_text(encoding="utf-8").splitlines():
            prefix, separator, command = line.partition(" --profile browser --profile tools ")
            assert separator, line  # also fails on "inherited": a variable of the shell leaked
            assert prefix.startswith("compose --env-file ")
            assert prefix.endswith("/sessions.env -f compose.yaml -p agentguard-browser")
            found.append(command.split(" -v /")[0])
        return found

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
LOGS = "logs --no-color migrate executor app console"  # never db
SUITE = [*ACCOUNTS, "run --rm -T", LOGS]


@pytest.fixture
def stack(tmp_path: Path, health: str) -> Stack:
    return Stack(tmp_path, health)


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
    hidden = stack.password_es not in shown and stack.password_en not in shown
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
