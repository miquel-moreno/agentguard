"""No test module reads a file when it is imported (TASK-020, owner-run fix).

The tests image carries `src/`, `tests/` and `migrations/` only, and an integration run
imports every module under `tests/` (unit tests are deselected by marker after import).
A module-level read of a repo file that is not in the image (`compose.yaml`,
`scripts/…`) therefore stops collection before any test runs.

Every module under `tests/` is parsed with `ast`. Code that runs at import time (module
and class bodies, decorators such as `parametrize` arguments, default argument values)
must not call `read_text`, `read_bytes`, `open`, `exec_module` or
`spec_from_file_location`, neither directly nor through a function of a test module that
does (followed across `from tests… import`). Such reads belong in fixtures or test
functions, which run only when the test does.
"""

import ast
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path

TESTS = Path(__file__).resolve().parents[1]
FORBIDDEN = frozenset({"read_text", "read_bytes", "open", "exec_module", "spec_from_file_location"})


@dataclass(frozen=True)
class Module:
    name: str
    tree: ast.Module


def _callee(call: ast.Call) -> str | None:
    if isinstance(call.func, ast.Name):
        return call.func.id
    if isinstance(call.func, ast.Attribute):
        return call.func.attr
    return None


def _calls(node: ast.AST) -> Iterator[ast.Call]:
    return (child for child in ast.walk(node) if isinstance(child, ast.Call))


def _imported(tree: ast.Module) -> dict[str, tuple[str, str]]:
    """Local name -> (test module, function name) for `from tests… import f [as g]`."""
    imported: dict[str, tuple[str, str]] = {}
    for node in tree.body:
        if isinstance(node, ast.ImportFrom) and (node.module or "").startswith("tests"):
            for alias in node.names:
                imported[alias.asname or alias.name] = (node.module or "", alias.name)
    return imported


def _functions(tree: ast.Module) -> dict[str, ast.FunctionDef | ast.AsyncFunctionDef]:
    return {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef)
    }


def _reading_functions(modules: list[Module]) -> set[tuple[str, str]]:
    """(module, function) pairs that read a file when called, to a fixed point."""
    reading: set[tuple[str, str]] = set()
    changed = True
    while changed:
        changed = False
        for module in modules:
            imported = _imported(module.tree)
            for name, function in _functions(module.tree).items():
                key = (module.name, name)
                if key in reading:
                    continue
                for call in _calls(function):
                    callee = _callee(call)
                    if callee is None:
                        continue
                    if (
                        callee in FORBIDDEN
                        or (isinstance(call.func, ast.Name) and (module.name, callee) in reading)
                        or (isinstance(call.func, ast.Name) and imported.get(callee) in reading)
                    ):
                        reading.add(key)
                        changed = True
                        break
    return reading


def _import_time(statements: list[ast.stmt]) -> Iterator[ast.AST]:
    """The expressions evaluated when these statements run at import time."""
    for statement in statements:
        yield from _evaluated(statement)


def _defaults(arguments: ast.arguments) -> list[ast.expr]:
    return [*arguments.defaults, *(d for d in arguments.kw_defaults if d is not None)]


def _evaluated(node: ast.AST) -> Iterator[ast.AST]:
    if isinstance(node, ast.FunctionDef | ast.AsyncFunctionDef):
        for expression in [*node.decorator_list, *_defaults(node.args)]:
            yield from _evaluated(expression)
        return
    if isinstance(node, ast.Lambda):
        for expression in _defaults(node.args):
            yield from _evaluated(expression)
        return
    if isinstance(node, ast.ClassDef):
        keywords = [keyword.value for keyword in node.keywords]
        for expression in [*node.decorator_list, *node.bases, *keywords]:
            yield from _evaluated(expression)
        yield from _import_time(node.body)
        return
    if isinstance(node, ast.Call):
        yield node
    for child in ast.iter_child_nodes(node):
        yield from _evaluated(child)


def offences(modules: list[Module]) -> list[str]:
    reading = _reading_functions(modules)
    found: list[str] = []
    for module in modules:
        local = {name for name in _functions(module.tree) if (module.name, name) in reading}
        imported = {name for name, target in _imported(module.tree).items() if target in reading}
        for node in _import_time(module.tree.body):
            if not isinstance(node, ast.Call):
                continue
            callee = _callee(node)
            if callee in FORBIDDEN or (
                isinstance(node.func, ast.Name) and callee in local | imported
            ):
                found.append(f"{module.name}:{node.lineno} calls {callee} at import time")
    return found


def _parse(name: str, source: str) -> Module:
    return Module(name, ast.parse(source))


def _test_modules() -> list[Module]:
    modules = []
    for path in sorted(TESTS.rglob("*.py")):
        relative = path.relative_to(TESTS.parent).with_suffix("")
        name = ".".join(relative.parts)
        modules.append(Module(name, ast.parse(path.read_text(encoding="utf-8"))))
    return modules


def test_no_test_module_reads_a_file_at_import_time() -> None:
    modules = _test_modules()
    assert len(modules) > 50, "the tests tree was not found"
    assert offences(modules) == []


# --- the guard itself catches what it must, and nothing that runs later ------------------


def test_guard_flags_a_module_level_read() -> None:
    source = 'from pathlib import Path\nTEXT = Path("compose.yaml").read_text()\n'
    assert offences([_parse("tests.unit.m", source)]) == [
        "tests.unit.m:2 calls read_text at import time"
    ]


def test_guard_flags_a_module_level_call_to_a_loader() -> None:
    source = (
        "def _load(path):\n"
        "    loader.exec_module(path)\n"
        "def _outer():\n"
        "    return _load('x')\n"
        "GEN = _outer()\n"
    )
    assert offences([_parse("tests.unit.m", source)]) == [
        "tests.unit.m:5 calls _outer at import time"
    ]


def test_guard_follows_imports_between_test_modules() -> None:
    helper = _parse("tests.helper", "def load():\n    return open('f')\n")
    user = _parse("tests.unit.m", "from tests.helper import load as get\nDATA = get()\n")
    assert offences([helper, user]) == ["tests.unit.m:2 calls get at import time"]


def test_guard_flags_decorators_defaults_and_class_bodies() -> None:
    source = (
        "def _cases():\n"
        "    return read_bytes()\n"
        "@pytest.mark.parametrize('case', _cases())\n"
        "def test_a(case): ...\n"
        "def test_b(x=open('f')): ...\n"
        "class C:\n"
        "    TEXT = p.read_text()\n"
    )
    assert offences([_parse("tests.unit.m", source)]) == [
        "tests.unit.m:3 calls _cases at import time",
        "tests.unit.m:5 calls open at import time",
        "tests.unit.m:7 calls read_text at import time",
    ]


def test_guard_allows_reads_that_run_with_the_test() -> None:
    source = (
        "import pytest\n"
        "def _load():\n"
        "    return p.read_text()\n"
        "@pytest.fixture\n"
        "def text():\n"
        "    return _load()\n"
        "def test_a():\n"
        "    assert open('f')\n"
        "class TestB:\n"
        "    def test_c(self):\n"
        "        assert _load()\n"
        "LATER = lambda: _load()\n"
    )
    assert offences([_parse("tests.unit.m", source)]) == []
