"""U (TASK-022, second external review R07): `scripts/regression-proof` refuses to run
unless the tree is exactly HEAD (untracked, non-ignored files included) and accepts
`--old <commit>` / `--file <path>` with the TASK-021 defaults unchanged.

Every case here stops at a precondition (exit 2) before the script creates a worktree,
runs `uv` or touches the network: arguments, a directory outside git, a modified or an
untracked file, an unknown commit, a file not committed at HEAD. The git repository is
a throwaway one under pytest's tmp_path. The script is read when a test runs (the tests
image does not carry `scripts/`).
"""

import os
import shutil
import subprocess
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[2] / "scripts" / "regression-proof"
FILE = "tests/regressions/test_audit_reproductions.py"


def _git_env(home: Path) -> dict[str, str]:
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


def _git(repo: Path, *args: str) -> str:
    result = _proc([GIT, *args], repo, _git_env(repo.parent))
    assert result.returncode == 0, result.stderr
    return result.stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A clean repository with one commit carrying the default regression file."""
    root = tmp_path / "repo"
    (root / "tests" / "regressions").mkdir(parents=True)
    (root / FILE).write_text("def test_placeholder() -> None:\n    pass\n", encoding="utf-8")
    (root / ".gitignore").write_text("ignored.txt\n", encoding="utf-8")
    _git(root, "init", "--quiet")
    _git(root, "add", ".")
    _git(root, "commit", "--quiet", "-m", "synthetic")
    return root


def _run(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return _proc([BASH, str(SCRIPT), *args], cwd, _git_env(cwd.parent))


def _worktrees(repo: Path) -> str:
    return _git(repo, "worktree", "list", "--porcelain")


# --- the script text ----------------------------------------------------------------------


def test_the_defaults_are_the_task_021_proof() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    assert 'OLD_COMMIT="82b59b1"' in text
    assert f'TEST_FILE="{FILE}"' in text


def test_untracked_files_count_and_every_check_precedes_the_worktree() -> None:
    text = SCRIPT.read_text(encoding="utf-8")
    worktree = text.index("git worktree add")
    for check in (
        "git rev-parse --show-toplevel",
        "git status --porcelain --untracked-files=normal",
        'git rev-parse --verify --quiet "${OLD_COMMIT}^{commit}"',
        'git cat-file -e "HEAD:${TEST_FILE}"',
    ):
        assert text.index(check) < worktree, check


# --- arguments ----------------------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [
        ("--bogus",),
        ("--old",),
        ("--file",),
        ("--old", "-x"),
        ("--old", "a;b"),
        ("--old", "$(id)"),
        ("--file", "../escape.py"),
        ("--file", "/abs/test_x.py"),
        ("--file", "tests/../x.py"),
        ("--file", "src/agentguard/main.py"),
        ("--file", "tests/regressions/test_x.txt"),
    ],
)
def test_a_bad_argument_exits_2(repo: Path, args: tuple[str, ...]) -> None:
    result = _run(repo, *args)
    assert result.returncode == 2, result.stderr
    assert _worktrees(repo).count("worktree ") == 1


# --- preconditions --------------------------------------------------------------------------


def test_outside_a_git_checkout_exits_2(tmp_path: Path) -> None:
    outside = tmp_path / "plain"
    outside.mkdir()
    result = _run(outside)
    assert result.returncode == 2
    assert "not inside a git checkout" in result.stderr


def test_an_untracked_file_exits_2(repo: Path) -> None:
    (repo / "stray.py").write_text("x = 1\n", encoding="utf-8")
    result = _run(repo)
    assert result.returncode == 2
    assert "untracked files" in result.stderr
    assert _worktrees(repo).count("worktree ") == 1


def test_a_modified_file_exits_2(repo: Path) -> None:
    (repo / FILE).write_text("def test_changed() -> None:\n    pass\n", encoding="utf-8")
    result = _run(repo)
    assert result.returncode == 2
    assert "uncommitted changes" in result.stderr


def test_an_unknown_commit_exits_2(repo: Path) -> None:
    result = _run(repo, "--old", "0123456789abcdef0123456789abcdef01234567")
    assert result.returncode == 2
    assert "not found" in result.stderr


def test_a_file_not_committed_at_head_exits_2_and_ignored_files_do_not_count(
    repo: Path,
) -> None:
    # An ignored file is not "untracked" for the check: the run reaches the next one.
    (repo / "ignored.txt").write_text("local\n", encoding="utf-8")
    result = _run(repo, "--old", "HEAD", "--file", "tests/regressions/test_missing.py")
    assert result.returncode == 2
    assert "is not committed at HEAD" in result.stderr
    assert _worktrees(repo).count("worktree ") == 1
