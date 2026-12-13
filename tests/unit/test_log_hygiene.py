"""U1 (TASK-018, external audit M02): no exception text can reach a normal log.

Every module under `src/agentguard` is parsed with `ast` and rejected if it:

- passes `exc_info=` or `stack_info=` to any call (a traceback quotes the message and
  the source lines around it);
- calls `.exception(...)` on anything (it logs with exc_info);
- imports `traceback`;
- hands a log call an exception object in any form other than its type name: the bare
  name, `str(exc)`, `repr(exc)`, an f-string or `%`/`format` of it, or attributes that
  carry its text (`exc.args`, `exc.orig`, `exc.statement`, ...).

`type(exc).__name__` and fixed-vocabulary attributes such as `exc.code.value` stay
allowed: that is how the code logs failures.
"""

import ast
from pathlib import Path

import pytest

import agentguard

SRC = Path(agentguard.__file__).resolve().parent
MODULES = sorted(SRC.rglob("*.py"))

LOG_METHODS = frozenset({"debug", "info", "warning", "warn", "error", "critical", "fatal", "log"})
FORBIDDEN_KEYWORDS = frozenset({"exc_info", "stack_info"})
# Attributes of an exception that hold (parts of) its text or the SQL/values behind it.
EXCEPTION_TEXT_ATTRS = frozenset(
    {
        "args",
        "orig",
        "statement",
        "params",
        "detail",
        "message",
        "msg",
        "add_note",
        "__notes__",
        "__cause__",
        "__context__",
        "__traceback__",
        "__str__",
        "__repr__",
    }
)


def _parents(tree: ast.AST) -> dict[ast.AST, ast.AST]:
    return {child: node for node in ast.walk(tree) for child in ast.iter_child_nodes(node)}


def _exception_names(tree: ast.AST) -> set[str]:
    return {
        node.name for node in ast.walk(tree) if isinstance(node, ast.ExceptHandler) and node.name
    }


def _is_type_name(name: ast.Name, parents: dict[ast.AST, ast.AST]) -> bool:
    """`type(<name>).__name__`."""
    call = parents.get(name)
    if not (
        isinstance(call, ast.Call)
        and isinstance(call.func, ast.Name)
        and call.func.id == "type"
        and call.args == [name]
    ):
        return False
    attribute = parents.get(call)
    return isinstance(attribute, ast.Attribute) and attribute.attr == "__name__"


def _is_safe_attribute(name: ast.Name, parents: dict[ast.AST, ast.AST]) -> bool:
    """`<name>.<attr>...` whose first attribute is not one that carries text."""
    attribute = parents.get(name)
    return (
        isinstance(attribute, ast.Attribute)
        and attribute.value is name
        and attribute.attr not in EXCEPTION_TEXT_ATTRS
    )


def _is_log_call(node: ast.Call) -> bool:
    return isinstance(node.func, ast.Attribute) and node.func.attr in LOG_METHODS


def violations(source: str, filename: str = "<source>") -> list[str]:
    """One line per offending construct: `file:line: what`. Never quotes the source."""
    tree = ast.parse(source, filename=filename)
    parents = _parents(tree)
    exception_names = _exception_names(tree)
    found: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import | ast.ImportFrom):
            modules = (
                [alias.name for alias in node.names]
                if isinstance(node, ast.Import)
                else [node.module or ""]
            )
            if any(m == "traceback" or m.startswith("traceback.") for m in modules):
                found.append(f"{filename}:{node.lineno}: imports traceback")
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if keyword.arg in FORBIDDEN_KEYWORDS:
                found.append(f"{filename}:{node.lineno}: passes {keyword.arg}=")
        if isinstance(node.func, ast.Attribute) and node.func.attr == "exception":
            found.append(f"{filename}:{node.lineno}: calls .exception(")
        if not _is_log_call(node):
            continue
        arguments: list[ast.expr] = [*node.args, *(k.value for k in node.keywords)]
        for argument in arguments:
            for inner in ast.walk(argument):
                if (
                    isinstance(inner, ast.Name)
                    and inner.id in exception_names
                    and not _is_type_name(inner, parents)
                    and not _is_safe_attribute(inner, parents)
                ):
                    found.append(f"{filename}:{node.lineno}: logs exception {inner.id!r}")
    return found


@pytest.mark.parametrize("path", MODULES, ids=lambda p: str(p.relative_to(SRC)))
def test_module_never_logs_exception_text(path: Path) -> None:
    source = path.read_text(encoding="utf-8")
    assert violations(source, str(path.relative_to(SRC))) == []


def test_the_scan_covers_the_package() -> None:
    names = {str(p.relative_to(SRC)) for p in MODULES}
    assert {"api/health.py", "api/correlation.py", "executor/main.py", "cli/keys.py"} <= names
    # TASK-039: the shared outermost layer and the console.
    assert {"asgi.py", "api/console.py", "console/app.py", "console/forms.py"} <= names


# --- the guard itself ---------------------------------------------------------------------

_BAD = {
    "exc_info": "logger.warning('x', exc_info=True)",
    "stack_info": "logger.info('x', stack_info=True)",
    "exception_method": "logger.exception('x')",
    "exception_on_anything": "log.exception('boom')",
    "traceback_import": "import traceback",
    "traceback_from": "from traceback import format_exc",
    "bare": "try:\n    pass\nexcept E as exc:\n    logger.error('x: %s', exc)",
    "str": "try:\n    pass\nexcept E as exc:\n    logger.error('x: %s', str(exc))",
    "repr": "try:\n    pass\nexcept E as error:\n    logger.error('x: %r', repr(error))",
    "fstring": "try:\n    pass\nexcept E as exc:\n    logger.error(f'x: {exc}')",
    "fstring_str": "try:\n    pass\nexcept E as exc:\n    logger.error(f'x: {str(exc)}')",
    "percent": "try:\n    pass\nexcept E as exc:\n    logger.error('x: %s' % exc)",
    "format": "try:\n    pass\nexcept E as exc:\n    logger.error('x: {}'.format(exc))",
    "args": "try:\n    pass\nexcept E as exc:\n    logger.error('x: %s', exc.args)",
    "orig": "try:\n    pass\nexcept E as exc:\n    logger.error('x: %s', exc.orig)",
    "log_method": "try:\n    pass\nexcept E as exc:\n    logger.log(40, 'x: %s', exc)",
    "module_logging": "try:\n    pass\nexcept E as exc:\n    logging.error('x %s', exc)",
}

_GOOD = {
    "type_name": "try:\n    pass\nexcept E as exc:\n    logger.error('x: %s', type(exc).__name__)",
    "code_value": "try:\n    pass\nexcept E as exc:\n    logger.warning('x: %s', exc.code.value)",
    "fixed": "logger.info('authentication failed: %s', reason)",
    "not_a_log_call": "try:\n    pass\nexcept E as exc:\n    raise Other(str(exc))",
}


@pytest.mark.parametrize("name", sorted(_BAD))
def test_the_guard_rejects(name: str) -> None:
    assert violations(_BAD[name]) != []


@pytest.mark.parametrize("name", sorted(_GOOD))
def test_the_guard_accepts(name: str) -> None:
    assert violations(_GOOD[name]) == []
