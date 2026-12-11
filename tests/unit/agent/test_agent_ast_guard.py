"""TASK-030 §4: the AST guard over every `.py` file under `examples/agent/` (ADR-003 D3,
Amendment 2).

It fails on:
- an import of `subprocess`, `socket`, `ssl`, `urllib`, `http.client`, `requests`,
  `aiohttp`, `pty`, `ctypes`, `importlib`, `pickle`, `marshal` or `shelve`;
- `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `os.posix_spawn*` (and the `os`
  file-writing calls), imported or referenced;
- a call to `eval`, `exec`, `compile` or `__import__`;
- `httpx` or `httpcore` anywhere (the gateway client is `agentguard.client`);
  `httpx2` anywhere but `anthropic_model.py` (the SDK's explicit HTTP client, Tech Lead
  decision in TASK-030: the SDK 2.x is built on `httpx2`);
- `anthropic` anywhere but `anthropic_model.py`;
- `agentguard.*` other than `agentguard.client` and `agentguard.domain`;
- `sqlite3` anywhere but `journal.py`;
- `open` with a write mode (or a mode that is not a literal), and the pathlib writing
  methods (`write_text`, `write_bytes`, `touch`, `mkdir`, `rmdir`, `unlink`,
  `symlink_to`, `hardlink_to`). The journal's SQLite connection is the only writer;
- (TASK-031) the environment: `os.environ` (and `os.environb`) anywhere but the entry
  point `__main__.py`, which hands it to `AgentConfig.from_env`; `os.getenv`,
  `os.getenvb`, `os.putenv` and `os.unsetenv` nowhere.

A positive control feeds each forbidden construct to the checker and expects it caught.
The tool list the orchestrator passes to the model, and the one the adapter sends, are
exactly `read_order` and `request_refund`.
"""

import ast
import json
from pathlib import Path

import httpx2
import pytest
from agentguard_agent.anthropic_model import AnthropicModel, build_http_client
from agentguard_agent.model import UserText
from agentguard_agent.tools import TOOL_SPECS
from pydantic import SecretStr

from tests.unit.agent.support import final_turn, read, tool_turn, world
from tests.unit.gateway_fakes import Script, action, json_answer

AGENT_ROOT = Path(__file__).resolve().parents[3] / "examples" / "agent"
ADAPTER = "agentguard_agent/anthropic_model.py"
JOURNAL = "agentguard_agent/journal.py"

FORBIDDEN_MODULES = (
    "subprocess",
    "socket",
    "ssl",
    "urllib",
    "http.client",
    "requests",
    "aiohttp",
    "pty",
    "ctypes",
    "importlib",
    "pickle",
    "marshal",
    "shelve",
)
OS_FORBIDDEN = frozenset(
    {
        "system",
        "popen",
        "fork",
        "forkpty",
        "open",
        "fdopen",
        "write",
        "remove",
        "unlink",
        "rename",
        "replace",
        "makedirs",
        "mkdir",
        "rmdir",
        "chmod",
        "chown",
        "truncate",
    }
)
OS_FORBIDDEN_PREFIXES = ("exec", "spawn", "posix_spawn")
# TASK-031: the environment is read in the entry point only.
OS_ENVIRONMENT = frozenset({"environ", "environb"})
OS_ENVIRONMENT_FORBIDDEN = frozenset({"getenv", "getenvb", "putenv", "unsetenv"})
ENTRY_POINT = "agentguard_agent/__main__.py"
FORBIDDEN_CALLS = frozenset({"eval", "exec", "compile", "__import__"})
PATH_WRITERS = frozenset(
    {"write_text", "write_bytes", "touch", "mkdir", "rmdir", "unlink", "symlink_to", "hardlink_to"}
)
ALLOWED_AGENTGUARD = ("agentguard.client", "agentguard.domain")
WRITE_MODE_CHARS = frozenset("wax+")


def _under(name: str, prefix: str) -> bool:
    return name == prefix or name.startswith(prefix + ".")


def _imported(node: ast.Import | ast.ImportFrom) -> list[str]:
    """The module names an import brings in (`from a import b` gives `a.b`)."""
    if isinstance(node, ast.Import):
        return [alias.name for alias in node.names]
    if node.level or node.module is None:  # relative: the package's own modules
        return []
    names = [f"{node.module}.{alias.name}" for alias in node.names]
    return names if node.module in ("agentguard", "http", "os") else [node.module, *names]


def _os_name_forbidden(name: str, relative: str) -> bool:
    if name in OS_ENVIRONMENT_FORBIDDEN:
        return True
    if name in OS_ENVIRONMENT:
        return relative != ENTRY_POINT
    return name in OS_FORBIDDEN or name.startswith(OS_FORBIDDEN_PREFIXES)


def _import_violations(name: str, relative: str) -> list[str]:
    found = [f"forbidden module {name}" for m in FORBIDDEN_MODULES if _under(name, m)]
    if name.startswith("os.") and _os_name_forbidden(name.removeprefix("os."), relative):
        found.append(f"forbidden os name {name}")
    if _under(name, "httpx") or _under(name, "httpcore") or _under(name, "httpcore2"):
        found.append(f"forbidden HTTP library {name}")
    if _under(name, "httpx2") and relative != ADAPTER:
        found.append(f"httpx2 outside the adapter: {name}")
    if _under(name, "anthropic") and relative != ADAPTER:
        found.append(f"anthropic outside the adapter: {name}")
    if _under(name, "sqlite3") and relative != JOURNAL:
        found.append(f"sqlite3 outside the journal: {name}")
    if _under(name, "agentguard") and not any(_under(name, a) for a in ALLOWED_AGENTGUARD):
        found.append(f"forbidden agentguard package {name}")
    return found


def _mode(call: ast.Call, positional: int) -> ast.expr | None:
    for keyword in call.keywords:
        if keyword.arg == "mode":
            return keyword.value
    return call.args[positional] if len(call.args) > positional else None


def _open_violation(call: ast.Call) -> str | None:
    func = call.func
    if isinstance(func, ast.Name) and func.id == "open":
        mode = _mode(call, 1)
    elif isinstance(func, ast.Attribute) and func.attr == "open":
        module_call = isinstance(func.value, ast.Name) and func.value.id in ("io", "builtins")
        mode = _mode(call, 1 if module_call else 0)
    else:
        return None
    if mode is None:
        return None  # the default mode reads
    if not (isinstance(mode, ast.Constant) and isinstance(mode.value, str)):
        return "open with a mode that is not a literal"
    return "open with a write mode" if WRITE_MODE_CHARS & set(mode.value) else None


def violations(source: str, relative: str) -> list[str]:
    tree = ast.parse(source)
    found: list[str] = []
    os_aliases = {"os"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            os_aliases |= {a.asname or a.name for a in node.names if a.name == "os"}
        if isinstance(node, ast.Import | ast.ImportFrom):
            for name in _imported(node):
                found.extend(_import_violations(name, relative))
        elif isinstance(node, ast.Attribute):
            target = node.value
            named = target.id if isinstance(target, ast.Name) else None
            if named in os_aliases and _os_name_forbidden(node.attr, relative):
                found.append(f"forbidden os name os.{node.attr}")
            if node.attr in PATH_WRITERS:
                found.append(f"file-writing method {node.attr}")
            if named == "builtins" and node.attr in FORBIDDEN_CALLS:
                found.append(f"forbidden call builtins.{node.attr}")
        if isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in FORBIDDEN_CALLS:
                found.append(f"forbidden call {node.func.id}")
            problem = _open_violation(node)
            if problem is not None:
                found.append(problem)
    return found


def _agent_files() -> list[Path]:
    return sorted(p for p in AGENT_ROOT.rglob("*.py") if "__pycache__" not in p.parts)


def test_the_guard_sees_every_agent_module() -> None:
    names = {p.relative_to(AGENT_ROOT).as_posix() for p in _agent_files()}
    assert {
        "agentguard_agent/__init__.py",
        ENTRY_POINT,
        ADAPTER,
        "agentguard_agent/config.py",
        "agentguard_agent/fake_model.py",
        JOURNAL,
        "agentguard_agent/messages.py",
        "agentguard_agent/model.py",
        "agentguard_agent/orchestrator.py",
        "agentguard_agent/prompts.py",
        "agentguard_agent/scenarios.py",
        "agentguard_agent/tools.py",
    } <= names


@pytest.mark.parametrize("path", _agent_files(), ids=lambda p: p.relative_to(AGENT_ROOT).as_posix())
def test_every_agent_file_passes_the_guard(path: Path) -> None:
    relative = path.relative_to(AGENT_ROOT).as_posix()
    assert violations(path.read_text(encoding="utf-8"), relative) == []


ORCHESTRATOR = "agentguard_agent/orchestrator.py"
CONFIG = "agentguard_agent/config.py"

_CAUGHT: list[tuple[str, str]] = [
    *[(f"import {m}", ORCHESTRATOR) for m in FORBIDDEN_MODULES],
    ("from subprocess import run", ORCHESTRATOR),
    ("import urllib.request", ORCHESTRATOR),
    ("from urllib import parse", CONFIG),
    ("from http import client", ORCHESTRATOR),
    ("from importlib import import_module", ORCHESTRATOR),
    ("import os\nos.system('id')", ORCHESTRATOR),
    ("import os\nos.popen('id')", ORCHESTRATOR),
    ("import os\nos.execv('/bin/sh', [])", ORCHESTRATOR),
    ("import os\nos.spawnl(0, 'x')", ORCHESTRATOR),
    ("import os\nos.posix_spawn('x', [], {})", ORCHESTRATOR),
    ("import os as o\no.execvp('x', [])", ORCHESTRATOR),
    ("from os import system", ORCHESTRATOR),
    ("from os import execl", JOURNAL),
    ("import os\nos.remove('f')", JOURNAL),
    ("eval('1')", ORCHESTRATOR),
    ("exec('x = 1')", ORCHESTRATOR),
    ("compile('1', 'f', 'eval')", ORCHESTRATOR),
    ("__import__('os')", ORCHESTRATOR),
    ("import builtins\nbuiltins.eval('1')", ORCHESTRATOR),
    ("import httpx", ORCHESTRATOR),
    ("import httpx", ADAPTER),  # plain httpx nowhere, the adapter included
    ("from httpx import Client", CONFIG),
    ("import httpcore", ADAPTER),
    ("import httpx2", ORCHESTRATOR),
    ("import httpx2", CONFIG),
    ("import anthropic", CONFIG),
    ("from anthropic import Anthropic", ORCHESTRATOR),
    ("import anthropic.types", "agentguard_agent/fake_model.py"),
    ("import agentguard", ORCHESTRATOR),
    ("import agentguard.persistence", ORCHESTRATOR),
    ("from agentguard.api import actions", ORCHESTRATOR),
    ("from agentguard import executor", ORCHESTRATOR),
    ("import agentguard.cli.keys", ORCHESTRATOR),
    ("from agentguard.testing import hooks", ORCHESTRATOR),
    ("from agentguard.demo.isolation_probe import SANDBOX_ENV_NAMES", CONFIG),
    ("from agentguard.auth.keys import issue", ORCHESTRATOR),
    ("import sqlite3", ORCHESTRATOR),
    ("open('f', 'w')", ORCHESTRATOR),
    ("open('f', mode='a')", JOURNAL),
    ("open('f', 'rb+')", ORCHESTRATOR),
    ("open('f', 'x')", ORCHESTRATOR),
    ("open('f', m)", ORCHESTRATOR),
    ("import io\nio.open('f', 'w')", ORCHESTRATOR),
    ("p.open('w')", ORCHESTRATOR),
    ("p.write_text('x')", ORCHESTRATOR),
    ("p.write_bytes(b'x')", JOURNAL),
    ("p.touch()", ORCHESTRATOR),
    ("p.mkdir()", JOURNAL),
    ("p.unlink()", ORCHESTRATOR),
    # TASK-031: the environment is read in the entry point only.
    ("import os\nos.environ", CONFIG),
    ("import os\nos.environ.get('ANTHROPIC_API_KEY')", ADAPTER),
    ("import os\nos.environb", ORCHESTRATOR),
    ("from os import environ", CONFIG),
    ("import os as o\no.environ['X']", JOURNAL),
    ("import os\nos.getenv('X')", ORCHESTRATOR),
    ("import os\nos.getenv('X')", ENTRY_POINT),  # never, the entry point included
    ("from os import getenv", ENTRY_POINT),
    ("import os\nos.putenv('X', 'y')", ENTRY_POINT),
    ("import os\nos.unsetenv('X')", ENTRY_POINT),
    ("import subprocess", ENTRY_POINT),
    ("import os\nos.system('id')", ENTRY_POINT),
    ("import httpx", ENTRY_POINT),
    ("import anthropic", ENTRY_POINT),
    ("import sqlite3", ENTRY_POINT),
    ("open('f', 'w')", ENTRY_POINT),
]


@pytest.mark.parametrize(("source", "relative"), _CAUGHT, ids=[f"{r}:{s}" for s, r in _CAUGHT])
def test_positive_control_each_forbidden_construct_is_caught(source: str, relative: str) -> None:
    assert violations(source, relative) != []


_ALLOWED: list[tuple[str, str]] = [
    ("import anthropic", ADAPTER),
    ("from anthropic.types import MessageParam", ADAPTER),
    ("import httpx2", ADAPTER),
    ("import sqlite3", JOURNAL),
    ("from agentguard.client.intent import IntentClient", CONFIG),
    ("from agentguard.client import intent", ORCHESTRATOR),
    ("from agentguard import client", ORCHESTRATOR),
    ("from agentguard.domain.tools import MAX_REFUND_MINOR", ORCHESTRATOR),
    ("import agentguard.domain.canonical", ORCHESTRATOR),
    ("open('f')", ORCHESTRATOR),
    ("open('f', 'rb')", ORCHESTRATOR),
    ("p.open()", ORCHESTRATOR),
    ("text.replace('a', 'b')", ORCHESTRATOR),
    ("import re\nre.compile('x')", ORCHESTRATOR),
    ("from pathlib import Path\nPath('x').is_absolute()", CONFIG),
    # TASK-031: the entry point reads the environment and hands it to the configuration.
    ("import os\nAgentConfig.from_env(os.environ)", ENTRY_POINT),
    ("from os import environ", ENTRY_POINT),
    ("import sys\nsys.stdin.readline(10)", ENTRY_POINT),
]


@pytest.mark.parametrize(("source", "relative"), _ALLOWED, ids=[f"{r}:{s}" for s, r in _ALLOWED])
def test_negative_control_what_is_allowed_passes(source: str, relative: str) -> None:
    assert violations(source, relative) == []


# --- the tool list -------------------------------------------------------------------------


def test_the_orchestrator_passes_exactly_the_two_tools(tmp_path: Path) -> None:
    script = Script(json_answer(201, action("DENIED", "RESOURCE_OUT_OF_SCOPE", result=None)))
    w = world(tmp_path, script, [tool_turn(read()), final_turn()])
    w.orchestrator.handle_user_message("x")
    assert len(w.model.tool_lists) == 2
    for tools in w.model.tool_lists:
        assert [spec.name for spec in tools] == ["read_order", "request_refund"]
        assert tuple(tools) == TOOL_SPECS
    w.close()


def test_the_adapter_sends_exactly_the_two_tools() -> None:
    bodies: list[dict[str, object]] = []

    def handler(request: httpx2.Request) -> httpx2.Response:
        bodies.append(json.loads(request.content))
        return httpx2.Response(
            200,
            json={
                "id": "msg_offline_000003",
                "type": "message",
                "role": "assistant",
                "model": "claude-haiku-5-5",
                "content": [{"type": "text", "text": "ok"}],
                "stop_reason": "end_turn",
                "stop_sequence": None,
                "usage": {"input_tokens": 1, "output_tokens": 1},
            },
        )

    client = build_http_client(None, transport=httpx2.MockTransport(handler))
    model = AnthropicModel(
        SecretStr("offline-test-not-a-key"), "claude-haiku-5-5", proxy_url=None, http_client=client
    )
    model.next_turn([UserText("x")], TOOL_SPECS)
    model.close()
    [body] = bodies
    tools = body["tools"]
    assert isinstance(tools, list)
    assert [tool["name"] for tool in tools] == ["read_order", "request_refund"]
