"""U (TASK-022): `scripts/regression-proof-db`, without Docker and without a worktree.

- Sourcing the script defines its functions only (it never runs `main`).
- `parse_args`: `--docker` is required and split into words; `--old` / `--file` default to
  071c378 and the R01 file; anything else, or shell syntax in a value, returns 2.
- `outcome` / `summarize`: a test proves the regression only if its line on the old commit
  is FAILED (an ERROR, a pass or no line at all is not) and on HEAD is PASSED, and pytest
  exited 1 on the old commit and 0 on HEAD; the output is one line per test,
  `<test>  FAIL@<old>  PASS@HEAD`, then the exit codes.
- The preconditions (git checkout, clean tree including untracked files, known commit, the
  file and its `__init__.py` committed at HEAD) exit 2 before any worktree or Docker call:
  the `--docker` given here is a path that does not exist.
- The script's text: the exact Compose commands, the project names, `down -v`, the trap,
  no `.env.demo`, no demo overlay.
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "regression-proof-db"
R01 = "tests/regressions_db/test_r01_reservation_cancel.py"
NO_DOCKER = "/nonexistent/docker"


def _env(home: Path) -> dict[str, str]:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CEILING_DIRECTORIES": str(home.parent),
        "GIT_AUTHOR_NAME": "Synthetic Author",
        "GIT_AUTHOR_EMAIL": "author@example.invalid",
        "GIT_COMMITTER_NAME": "Synthetic Author",
        "GIT_COMMITTER_EMAIL": "author@example.invalid",
    }


BASH = shutil.which("bash") or "/bin/bash"
GIT = shutil.which("git") or "/usr/bin/git"


def _proc(argv: list[str], cwd: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    # The only process call: absolute bash or git, arguments built by these tests.
    return subprocess.run(  # noqa: S603 - fixed executables, test-made arguments
        argv, cwd=cwd, env=env, capture_output=True, text=True, timeout=60, check=False
    )


def _bash(snippet: str, *args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    """Source the script, then run `snippet` with `args` as $1…"""
    return _proc([BASH, "-c", f'source "$0"; {snippet}', str(SCRIPT), *args], cwd, _env(cwd))


def _run(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return _proc([BASH, str(SCRIPT), *args], cwd, _env(cwd.parent))


# --- sourcing and arguments -----------------------------------------------------------------


def test_sourcing_defines_functions_and_runs_nothing(tmp_path: Path) -> None:
    result = _bash("type -t main parse_args outcome summarize cleanup", cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout.split() == ["function"] * 5


_SHOW = 'parse_args "$@"; printf "%s\\n" "$OLD_COMMIT" "$TEST_FILE" "${DOCKER_CMD[@]}"'


def test_defaults_and_a_two_word_docker(tmp_path: Path) -> None:
    result = _bash(_SHOW, "--docker", "sudo docker", cwd=tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["071c378", R01, "sudo", "docker"]


def test_explicit_old_and_file(tmp_path: Path) -> None:
    result = _bash(
        _SHOW,
        "--old",
        "82b59b1",
        "--file",
        "tests/regressions_db/test_other.py",
        "--docker",
        "docker",
        cwd=tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.splitlines() == ["82b59b1", "tests/regressions_db/test_other.py", "docker"]


@pytest.mark.parametrize(
    "args",
    [
        (),
        ("--old", "071c378"),
        ("--docker",),
        ("--docker", ""),
        ("--docker", "docker; id"),
        ("--docker", "$(id)"),
        ("--docker", "docker", "--bogus"),
        ("--docker", "docker", "--old", "-x"),
        ("--docker", "docker", "--old", "a b"),
        ("--docker", "docker", "--file", "../x.py"),
        ("--docker", "docker", "--file", "tests/../x.py"),
        ("--docker", "docker", "--file", "/abs/test_x.py"),
        ("--docker", "docker", "--file", "tests/x.txt"),
    ],
)
def test_a_bad_argument_returns_2(tmp_path: Path, args: tuple[str, ...]) -> None:
    result = _bash('parse_args "$@"', *args, cwd=tmp_path)
    assert result.returncode == 2
    assert _run(tmp_path, *args).returncode == 2


# --- outcome and summary ----------------------------------------------------------------------

A = f"{R01}::test_a"
B = f"{R01}::test_b"


def _summary(
    tmp_path: Path, old: str, head: str, old_status: str = "1", head_status: str = "0"
) -> subprocess.CompletedProcess[str]:
    (tmp_path / "old.txt").write_text(old, encoding="utf-8")
    (tmp_path / "head.txt").write_text(head, encoding="utf-8")
    return _bash(
        'summarize old.txt head.txt 071c378 "$1" "$2"', old_status, head_status, cwd=tmp_path
    )


FAILED_ON_OLD = f"FAILED {A} - AssertionError: assert ...\nFAILED {B} - assert (...)\n"
PASSED_ON_HEAD = f"PASSED {A}\nPASSED {B}\n"


def test_every_test_fails_on_old_and_passes_on_head(tmp_path: Path) -> None:
    result = _summary(tmp_path, "noise\n" + FAILED_ON_OLD, PASSED_ON_HEAD + "2 passed\n")
    assert result.returncode == 0, result.stdout
    assert result.stdout.splitlines() == [
        "test_a  FAIL@071c378  PASS@HEAD",
        "test_b  FAIL@071c378  PASS@HEAD",
        "regression-proof-db: pytest exit 1@071c378 0@HEAD",
        "regression-proof-db: PASS (2 tests fail on 071c378 and pass on HEAD)",
    ]


@pytest.mark.parametrize(
    ("old", "head", "statuses", "line"),
    [
        # An ERROR (fixture, setup, teardown) on the old commit is not a failure by assertion.
        (f"ERROR {A} - psycopg.OperationalError\nFAILED {B} - assert\n", PASSED_ON_HEAD,
         ("1", "0"), "test_a  ERROR@071c378  PASS@HEAD"),
        # FAILED and a teardown ERROR for the same test: ERROR wins.
        (FAILED_ON_OLD + f"ERROR {A} - teardown\n", PASSED_ON_HEAD, ("1", "0"),
         "test_a  ERROR@071c378  PASS@HEAD"),
        # The regression does not reproduce on the old commit.
        (f"PASSED {A}\nFAILED {B} - assert\n", PASSED_ON_HEAD, ("1", "0"),
         "test_a  PASS@071c378  PASS@HEAD"),
        # Not fixed on HEAD.
        (FAILED_ON_OLD, f"FAILED {A} - assert\nPASSED {B}\n", ("1", "1"),
         "test_a  FAIL@071c378  FAIL@HEAD"),
        # A test that only exists on HEAD's run.
        (f"FAILED {B} - assert\n", PASSED_ON_HEAD, ("1", "0"),
         "test_a  NOT_RUN@071c378  PASS@HEAD"),
        # The right lines, but pytest's exit code says something else went wrong.
        (FAILED_ON_OLD, PASSED_ON_HEAD, ("2", "0"),
         "regression-proof-db: pytest exit 2@071c378 0@HEAD"),
        (FAILED_ON_OLD, PASSED_ON_HEAD, ("1", "99"),
         "regression-proof-db: pytest exit 1@071c378 99@HEAD"),
        # A build failure on both sides: no result line at all.
        ("build failed\n", "build failed\n", ("99", "99"),
         "regression-proof-db: no test result in either output"),
    ],
)  # fmt: skip
def test_anything_else_fails_the_proof(
    tmp_path: Path, old: str, head: str, statuses: tuple[str, str], line: str
) -> None:
    result = _summary(tmp_path, old, head, *statuses)
    assert result.returncode == 1
    lines = result.stdout.splitlines()
    assert line in lines
    assert lines[-1] == "regression-proof-db: FAIL"


# --- preconditions (exit 2 before any worktree or Docker call) --------------------------------


def _git(repo: Path, *args: str) -> str:
    result = _proc([GIT, *args], repo, _env(repo.parent))
    assert result.returncode == 0, result.stderr
    return result.stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "tests" / "regressions_db").mkdir(parents=True)
    (root / R01).write_text("def test_placeholder() -> None:\n    pass\n", encoding="utf-8")
    (root / "tests" / "regressions_db" / "__init__.py").write_text("", encoding="utf-8")
    (root / ".gitignore").write_text("ignored.txt\n", encoding="utf-8")
    _git(root, "init", "--quiet")
    _git(root, "add", ".")
    _git(root, "commit", "--quiet", "-m", "synthetic")
    return root


def _single_worktree(repo: Path) -> bool:
    return _git(repo, "worktree", "list", "--porcelain").count("worktree ") == 1


def test_outside_a_git_checkout_exits_2(tmp_path: Path) -> None:
    outside = tmp_path / "plain"
    outside.mkdir()
    result = _run(outside, "--docker", NO_DOCKER)
    assert result.returncode == 2
    assert "not inside a git checkout" in result.stderr


def test_an_untracked_file_exits_2(repo: Path) -> None:
    (repo / "stray.py").write_text("x = 1\n", encoding="utf-8")
    result = _run(repo, "--docker", NO_DOCKER)
    assert result.returncode == 2
    assert "untracked files" in result.stderr
    assert _single_worktree(repo)


def test_an_unknown_commit_exits_2(repo: Path) -> None:
    result = _run(repo, "--docker", NO_DOCKER)  # the default 071c378 is not in this repo
    assert result.returncode == 2
    assert "commit 071c378 not found" in result.stderr
    assert _single_worktree(repo)


def test_a_file_not_committed_at_head_exits_2(repo: Path) -> None:
    (repo / "ignored.txt").write_text("local\n", encoding="utf-8")  # ignored: not a blocker
    result = _run(
        repo, "--docker", NO_DOCKER, "--old", "HEAD", "--file", "tests/regressions_db/test_no.py"
    )
    assert result.returncode == 2
    assert "is not committed at HEAD" in result.stderr
    assert _single_worktree(repo)


def test_a_package_without_init_exits_2(repo: Path) -> None:
    (repo / "tests" / "other").mkdir()
    (repo / "tests" / "other" / "test_x.py").write_text("", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "--quiet", "-m", "no init")
    result = _run(repo, "--docker", NO_DOCKER, "--old", "HEAD", "--file", "tests/other/test_x.py")
    assert result.returncode == 2
    assert "tests/other/__init__.py is not committed at HEAD" in result.stderr
    assert _single_worktree(repo)


# --- the script text ---------------------------------------------------------------------------


def _code() -> str:
    """The script without its comment lines."""
    lines = SCRIPT.read_text(encoding="utf-8").splitlines()
    return "\n".join(line for line in lines if not line.lstrip().startswith("#"))


def test_the_compose_commands() -> None:
    code = _code()
    assert 'build migrate tests >"${report}.build"' in code
    assert 'run --rm -T \\\n    -e "PYTEST_ADDOPTS=-rA -p no:cacheprovider"' in code
    assert 'tests pytest -p no:cacheprovider -m integration "$TEST_FILE"' in code
    assert code.count("down -v --remove-orphans") >= 2  # after each run and in the trap
    assert "agentguard-proof-old" in code and "agentguard-proof-head" in code
    assert '--env-file "$EMPTY_ENV" -f compose.yaml -p "$project" --profile test' in code


def test_the_trap_and_the_precondition_order() -> None:
    code = _code()
    assert "trap cleanup EXIT" in code
    for step in ("worktree remove --force", "worktree prune", 'rm -rf "$WORKDIR"'):
        assert step in code
    main = code[code.index("main() {") :]
    first_worktree = main.index("git worktree add")
    for check in (
        "git rev-parse --show-toplevel",
        "git status --porcelain --untracked-files=normal",
        "^{commit}",
        'git cat-file -e "HEAD:${TEST_FILE}"',
        'git cat-file -e "HEAD:${package_init}"',
    ):
        assert main.index(check) < first_worktree, check


def test_never_the_demo_environment_or_an_env_dump() -> None:
    code = _code()
    for forbidden in (
        ".env.demo",
        "compose.demo.yaml",
        "printenv",
        "env |",
        "set -x",
        "--env-file .env",
    ):
        assert forbidden not in code, forbidden
