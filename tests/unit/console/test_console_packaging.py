"""What the console may import, what its image installs, and the vendored files
(TASK-039; ADR-004 §3, §14, Amendment 1 DR-13).

- AST guard: the console imports no `agentguard` module but its own package, the domain, the
  configuration names it needs, the log configuration, the correlation helpers and the
  shared ASGI layer; and no database or template-marking library. One exception, for
  `store.py` alone: a few names of `agentguard.db` and SQLAlchemy (TASK-041, TASK-042);
- the same for the running process, transitively, in a fresh interpreter; and the gateway
  and the executor start without the template engine;
- the dependency group and the image stages;
- the wheel carries the templates and the static files;
- the checksums of the owner's binaries, and their record in FONTS.md.
"""

import ast
import hashlib
import re
import shutil
import subprocess
import sys
import tomllib
import zipfile
from pathlib import Path

import pytest

from agentguard.console.static_files import STATIC_ROOT
from tests.unit.agent.test_agent_packaging import (
    installs_dev_group,
    stage_bases,
    stages,
    uv_sync_lines,
)

ROOT = Path(__file__).resolve().parents[3]
CONSOLE_ROOT = ROOT / "src" / "agentguard" / "console"
JINJA_PIN = "jinja2==3.1.6"
ARGON2_PIN = "argon2-cffi==25.1.0"

# --- the AST guard ------------------------------------------------------------------------

ALLOWED_MODULES = ("console", "domain", "logging_config", "correlation", "asgi")
ALLOWED_CONFIG_NAMES = {
    "CONSOLE_DATABASE_SECRETS",
    "CONSOLE_SECRETS",
    "ConfigurationError",
    "Settings",
    "refuse_changed_session_durations",
    "refuse_debug_outside_dev_or_test",
    "refuse_development_secrets",
    "refuse_test_hooks_outside_test",
    "require_console_database_url",
    "require_console_token",
}
# TASK-041: one module of the console, and only that one, reaches the database, with these
# names. `build_console_engine` refuses any login but `console_app`, so neither the owner's
# engine nor another service's can be built from here; what that login may do is the
# database's business (migration 0015; tests/integration/test_console_accounts.py).
STORE = "store.py"
STORE_NAMES = {
    "agentguard.db": {"EngineProbe", "build_console_engine"},
    "sqlalchemy": {"Connection", "Engine", "text"},  # TASK-042: the statements
    "sqlalchemy.exc": {"SQLAlchemyError"},
}
FORBIDDEN_LIBRARIES = {"sqlalchemy", "psycopg", "alembic", "markupsafe", "importlib", "subprocess"}


def _allowed(module: str) -> bool:
    return any(
        module == f"agentguard.{name}" or module.startswith(f"agentguard.{name}.")
        for name in ALLOWED_MODULES
    )


def violations(source: str, *, store: bool = False) -> list[str]:
    found = []
    database_names = STORE_NAMES if store else {}
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in FORBIDDEN_LIBRARIES or (
                    root == "agentguard" and not _allowed(alias.name)
                ):
                    found.append(alias.name)
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if node.level:
                found.append("relative import")
            elif module in database_names:
                found += [a.name for a in node.names if a.name not in database_names[module]]
            elif module.split(".")[0] in FORBIDDEN_LIBRARIES:
                found.append(module)
            elif module == "agentguard":
                found += [a.name for a in node.names if not _allowed(f"agentguard.{a.name}")]
            elif module == "agentguard.config":
                found += [a.name for a in node.names if a.name not in ALLOWED_CONFIG_NAMES]
            elif module.startswith("agentguard.") and not _allowed(module):
                found.append(module)
        elif isinstance(node, ast.Name) and node.id in ("eval", "exec", "__import__"):
            found.append(node.id)
    return found


def test_the_console_imports_only_what_it_may() -> None:
    paths = sorted(CONSOLE_ROOT.rglob("*.py"))
    assert {"app.py", "gate.py", "settings.py", STORE} <= {path.name for path in paths}
    for path in paths:
        store = path == CONSOLE_ROOT / STORE
        assert violations(path.read_text(encoding="utf-8"), store=store) == [], path.name


def test_the_image_has_no_test_hook() -> None:
    """The race tests stop transactions in a subclass of the store that lives in `tests/`
    (tests/integration/console_support.py), which the image does not have. In the package,
    `_pause` is one method without a body, and nothing loads `agentguard.testing`."""
    for path in sorted(CONSOLE_ROOT.rglob("*.py")):
        assert "agentguard.testing" not in path.read_text(encoding="utf-8"), path.name
    loaded = _modules_after("import agentguard.serve, agentguard.console.app")
    assert not {name for name in loaded if name.startswith("agentguard.testing")}
    tree = ast.parse((CONSOLE_ROOT / STORE).read_text(encoding="utf-8"))
    [hook] = [n for n in ast.walk(tree) if isinstance(n, ast.FunctionDef) and n.name == "_pause"]
    [only] = hook.body
    assert isinstance(only, ast.Expr) and isinstance(only.value, ast.Constant)  # the docstring


def test_the_store_really_needs_its_exception() -> None:
    source = (CONSOLE_ROOT / STORE).read_text(encoding="utf-8")
    assert set(violations(source)) == {"agentguard.db", "sqlalchemy", "sqlalchemy.exc"}


@pytest.mark.parametrize(
    "line",
    [
        "from agentguard.db import build_engine",
        "from agentguard.db import build_admin_engine",
        "from agentguard.db import _engine",
        "from agentguard.db import *",
        "import agentguard.db",
        "from agentguard import db",
        "from sqlalchemy import create_engine",
        "import sqlalchemy",
        "from sqlalchemy.engine import create_engine",
        "from psycopg import connect",
        "from agentguard.persistence import accounts",
        "from agentguard.persistence.roles import enter_role",
    ],
)
def test_positive_control_the_store_gets_nothing_else(line: str) -> None:
    assert violations(line, store=True) != []


@pytest.mark.parametrize(
    "line",
    [
        "import agentguard.persistence",
        "from agentguard.persistence import approvals",
        "from agentguard.persistence.approvals import decide",
        "from agentguard import persistence",
        "from agentguard.executor.main import create_app",
        "from agentguard.api.problems import problem_response",
        "import agentguard.api.correlation as c",
        "from agentguard.db import get_database_probe",
        "from agentguard import db",
        "from agentguard.main import create_app",
        "from agentguard.auth.service_token import token_matches",
        "from agentguard.config import get_settings",
        "import agentguard.config",
        "from agentguard import config",
        "from ..persistence import approvals",
        "import sqlalchemy",
        "from psycopg import connect",
        "from markupsafe import Markup",
        "def f():\n    from agentguard.api import console",
        "eval('1')",
        "__import__('agentguard.db')",
    ],
)
def test_positive_control_the_guard_catches(line: str) -> None:
    assert violations(line) != []


# --- the running processes ----------------------------------------------------------------


def _modules_after(code: str) -> set[str]:
    """The modules a fresh interpreter has loaded after `code`."""
    program = f"import sys\n{code}\nprint('\\n'.join(sorted(sys.modules)))"
    result = subprocess.run(  # noqa: S603 - fixed program, this interpreter
        [sys.executable, "-c", program], capture_output=True, text=True, check=True, timeout=60
    )
    return set(result.stdout.split())


def test_the_console_process_never_loads_the_gateways_code() -> None:
    loaded = _modules_after("import agentguard.serve, agentguard.console.app")
    assert "agentguard.console.app" in loaded and "jinja2" in loaded
    for module in ("persistence", "executor", "api", "auth", "main", "policy", "cli"):
        assert f"agentguard.{module}" not in loaded, module
    assert "agentguard.db" in loaded  # through `store` only (the AST guard above)
    assert "anthropic" not in loaded


def test_the_gateway_and_the_executor_need_neither_templates_nor_password_hashing() -> None:
    # Importing a blocked module would raise ImportError.
    blocked = "sys.modules['jinja2'] = None\nsys.modules['argon2'] = None\n"
    loaded = _modules_after(
        blocked + "import agentguard.serve, agentguard.main, agentguard.executor.main"
    )
    assert "agentguard.main" in loaded
    assert not {name for name in loaded if name.startswith("agentguard.console")}


# --- the dependency group and the image ---------------------------------------------------


def _groups(sync_line: str) -> set[str]:
    return set(re.findall(r"--(?:only-)?group[ =](\S+)", sync_line))


def _dockerfile() -> str:
    return (ROOT / "Dockerfile").read_text(encoding="utf-8")


def test_the_console_group_is_pinned_and_in_dev() -> None:
    document = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    groups = document["dependency-groups"]
    assert groups["console"] == [ARGON2_PIN, JINJA_PIN]
    assert {"include-group": "console"} in groups["dev"]
    project = " ".join(document["project"]["dependencies"]).lower()
    assert "jinja2" not in project and "argon2" not in project
    # Not in the agent's or the browser tests' image either.
    others = {name: entries for name, entries in groups.items() if name not in ("console", "dev")}
    assert {"agent", "browser"} <= set(others)
    assert "argon2" not in repr(others) and "include-group" not in repr(others)


def test_the_lock_pins_the_groups_packages_with_hashes() -> None:
    lock = tomllib.loads((ROOT / "uv.lock").read_text(encoding="utf-8"))
    names = ("jinja2", "markupsafe", "argon2-cffi", "argon2-cffi-bindings", "cffi", "pycparser")
    for name in names:
        [package] = [p for p in lock["package"] if p["name"] == name]
        artifacts = [package.get("sdist", {}), *package.get("wheels", [])]
        assert artifacts and all(a["hash"].startswith("sha256:") for a in artifacts if a), name


def test_only_the_console_and_test_stages_can_install_the_console_group() -> None:
    by_stage = stages(_dockerfile())
    for stage in ("runtime", "agent"):
        lines = uv_sync_lines(by_stage[stage])
        assert len(lines) == 2
        for line in lines:
            assert not installs_dev_group(line), line
            assert "--all-groups" not in line and "console" not in _groups(line), line
    assert any(installs_dev_group(line) for line in uv_sync_lines(by_stage["test"]))


def test_the_console_stage() -> None:
    dockerfile = _dockerfile()
    assert stage_bases(dockerfile)["console"] == "base"
    assert stages(dockerfile)["console"] == [
        "RUN uv sync --frozen --no-dev --group console --no-install-project",
        "COPY src ./src",
        "COPY LICENSE NOTICE ./",
        "RUN uv sync --frozen --no-dev --group console --no-editable",
        "USER app",  # uid 10001 (base stage)
        "EXPOSE 8002",
        'CMD ["python", "-m", "agentguard.serve", "console", "--host", "0.0.0.0", "--port", '
        '"8002"]',
    ]
    assert re.search(r"useradd --system --uid 10001", dockerfile)


def test_the_wheel_contains_the_templates_and_the_static_files(tmp_path: Path) -> None:
    """The image installs the project with `--no-editable`, i.e. from this wheel."""
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("uv is not on PATH")
    subprocess.run(  # noqa: S603 - fixed arguments, uv from PATH
        [uv, "build", "--wheel", "--offline", "--out-dir", str(tmp_path), str(ROOT)],
        capture_output=True,
        check=True,
        timeout=120,
    )
    [wheel] = tmp_path.glob("*.whl")
    with zipfile.ZipFile(wheel) as archive:
        packed = {name: archive.read(name) for name in archive.namelist() if name[-1] != "/"}
    expected = [
        path
        for folder in ("templates", "static", "data")
        for path in sorted((CONSOLE_ROOT / folder).rglob("*"))
        if path.is_file()
    ]
    # 18 templates, 2 CSS, 1 script (TASK-044), FONTS.md, the 13 owner files and the list of
    # common passwords.
    assert len(expected) == 36
    for path in expected:
        name = path.relative_to(ROOT / "src").as_posix()
        assert packed.get(name) == path.read_bytes(), name


# --- the vendored binaries ----------------------------------------------------------------

BINARIES = {
    "fonts/ibm-plex-sans-latin-400-normal.woff2": (
        "3b646991d30055a93a4ecc499713d4347953a74a947ecab435ab72070cbdab0e"
    ),
    "fonts/ibm-plex-sans-latin-500-normal.woff2": (
        "0717336fb31fcdcde4b8deb3675bb4a0f7f6d484864afcd6751ac29975962203"
    ),
    "fonts/ibm-plex-sans-latin-600-normal.woff2": (
        "8960851d691c054ed38e259bdcf1a6190d157b4203ed5bb32c632a863fb8ec2f"
    ),
    "fonts/ibm-plex-sans-latin-400-italic.woff2": (
        "6de912e531b6c98084f1b2d5e5a91bad77be4e68bc4e396e43c46fc435e5f3d9"
    ),
    "fonts/ibm-plex-mono-latin-400-normal.woff2": (
        "7ced53420784c93cecccb7c27237594f0e41e5a7990581565f0aef8eda9e9d2f"
    ),
    "fonts/ibm-plex-mono-latin-500-normal.woff2": (
        "6e618344335cc436ffd25deba4f4cb5a60ca6c3a4832e67f236ca43922f74eea"
    ),
    "fonts/LICENSE-ibm-plex-sans.txt": (
        "d0283623ef57e722fd0eb688a8041589670c608ab780cd3612d06ba6f153d3fd"
    ),
    "fonts/LICENSE-ibm-plex-mono.txt": (
        "23b0a9d0c6d3f140a0b77e483c5cfa6bba574325ef5cb189ed9f2fec4884533f"
    ),
    "brand/actarven-wordmark-original.png": (
        "b5ab90c3b51324cebad128182497f794378e491371c28cc7d277ecddd5aef7de"
    ),
    "brand/actarven-wordmark-original-on-dark.png": (
        "88333534ef8a606d571a42a2422838fc7cae7e0844ffe8a9a200b0066e1911e9"
    ),
    "brand/favicon.ico": "58838a3e70ff816fd711e71f237e9aa73efbaefaa206e6874584fb97807101fb",
    "brand/favicon-32.png": "ede98cf147c061d38ca09596a403e80615b73e6328a1eb3dd29bf7bf407e8007",
    "brand/favicon-180.png": "1a14ff6e401986a0786e52b972134315441416b96e1a16d672f5d49815c6c26d",
}


@pytest.mark.parametrize("name", sorted(BINARIES))
def test_the_owners_binaries_are_unchanged(name: str) -> None:
    assert hashlib.sha256((STATIC_ROOT / name).read_bytes()).hexdigest() == BINARIES[name]


def test_there_is_no_other_static_file() -> None:
    found = {p.relative_to(STATIC_ROOT).as_posix() for p in STATIC_ROOT.rglob("*") if p.is_file()}
    assert found == {
        *BINARIES,
        "css/tokens.css",
        "css/console.css",
        "fonts/FONTS.md",
        "js/console.js",  # TASK-044
    }


def test_the_fonts_record_is_complete() -> None:
    record = (STATIC_ROOT / "fonts" / "FONTS.md").read_text(encoding="utf-8")
    recorded = dict(re.findall(r"^\| `([^`]+)` \|.*`([0-9a-f]{64})` \|$", record, flags=re.M))
    expected = {
        name.removeprefix("fonts/"): digest
        for name, digest in BINARIES.items()
        if name.startswith("fonts/")
    }
    assert recorded == expected
    for fact in ("5.3.1", "5.3.2", "latin", "SIL Open Font License 1.1", "@fontsource/"):
        assert fact in record
