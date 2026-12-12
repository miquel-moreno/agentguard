"""The SQL oracles stay independent of the code they check (TASK-019, M03; TASK-032).

Two kinds of check exist side by side: the chain check, which runs the operator's
verifier (`trace_request`), and the raw-SQL oracles, which must not reuse that code:

- `agentguard.sql_oracle` (`oracle_violations` and `ORACLE_QUERIES`, O1-O8): extracted
  from `tests/integration/invariants.py` in TASK-032 so that the owner's demo oracle can
  run it inside the runtime image; the integration invariants import it from there and
  define no oracle of their own;
- `agentguard.demo.oracle` (`demo_violations`, `DEMO_QUERIES`, `OTHER_TENANT_QUERIES`):
  the real-model run's policy, scope, approval, balance and other-tenant checks
  (TASK-032, P4-B3). Its trace step (`trace_failures`) runs the verifier on purpose and
  is outside the oracle's names.

This test parses the modules (no database needed) and fails if an oracle's function or
query table names the verifier, the evidence check, the trace or the audit catalogue, if
a query is anything but a plain SQL string literal, or if `agentguard.sql_oracle` imports
anything from the package at all.
"""

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
SRC = ROOT / "src" / "agentguard"
SQL_ORACLE = SRC / "sql_oracle.py"
DEMO_ORACLE = SRC / "demo" / "oracle.py"
INVARIANTS = ROOT / "tests" / "integration" / "invariants.py"

ORACLES = {
    "sql_oracle": (SQL_ORACLE, {"oracle_violations", "ORACLE_QUERIES"}, "oracle_violations"),
    "demo_oracle": (
        DEMO_ORACLE,
        {"demo_violations", "DEMO_QUERIES", "OTHER_TENANT_QUERIES"},
        "demo_violations",
    ),
}
FORBIDDEN = {
    "verify_chain",
    "verify_request_evidence",
    "trace_request",
    "trace_correlation",
    "trace_failures",
    "render",
    "CATALOGUE",
    "audit_cli",
    "audit",
    "EventSpec",
    "validate_payload_values",
    "evaluate",
    "reevaluate_for_execution",
}


def _tree(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def _oracle_nodes(tree: ast.Module, names: set[str]) -> list[ast.AST]:
    nodes: list[ast.AST] = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in names:
            nodes.append(node)
        targets = (
            node.targets
            if isinstance(node, ast.Assign)
            else [node.target]
            if isinstance(node, ast.AnnAssign)
            else []
        )
        if any(isinstance(t, ast.Name) and t.id in names for t in targets):
            nodes.append(node)
    return nodes


def _names(node: ast.AST) -> set[str]:
    found: set[str] = set()
    for child in ast.walk(node):
        if isinstance(child, ast.Name):
            found.add(child.id)
        elif isinstance(child, ast.Attribute):
            found.add(child.attr)
    return found


@pytest.mark.parametrize("oracle", sorted(ORACLES))
def test_the_oracle_exists_and_names_none_of_the_audited_code(oracle: str) -> None:
    path, names, function = ORACLES[oracle]
    nodes = _oracle_nodes(_tree(path), names)
    assert {getattr(n, "name", None) for n in nodes} >= {function}
    assert len(nodes) == len(names)
    used = set().union(*(_names(n) for n in nodes))
    assert used & FORBIDDEN == set()


@pytest.mark.parametrize("oracle", sorted(ORACLES))
def test_the_oracle_queries_are_plain_sql_literals(oracle: str) -> None:
    path, names, _function = ORACLES[oracle]
    tables = [n for n in _oracle_nodes(_tree(path), names) if not isinstance(n, ast.FunctionDef)]
    assert tables
    for table in tables:
        value = table.value if isinstance(table, ast.Assign | ast.AnnAssign) else None
        assert isinstance(value, ast.Tuple) and value.elts
        for entry in value.elts:
            assert isinstance(entry, ast.Tuple) and len(entry.elts) == 2
            for part in entry.elts:  # (name, sql): string literals, implicitly concatenated
                assert isinstance(part, ast.Constant) and isinstance(part.value, str)


def test_the_sql_oracle_imports_nothing_from_the_package() -> None:
    for node in ast.walk(_tree(SQL_ORACLE)):
        if isinstance(node, ast.Import):
            assert all(not a.name.startswith("agentguard") for a in node.names)
        if isinstance(node, ast.ImportFrom):
            assert node.level == 0
            assert node.module is not None and not node.module.startswith("agentguard")


def test_the_integration_invariants_use_the_extracted_oracle_and_define_none() -> None:
    tree = _tree(INVARIANTS)
    imported = {
        (node.module, alias.name)
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom)
        for alias in node.names
    }
    assert ("agentguard.sql_oracle", "oracle_violations") in imported
    defined = _oracle_nodes(tree, {"oracle_violations", "ORACLE_QUERIES", "_ORACLE_QUERIES"})
    assert defined == []


def test_the_guard_sees_a_forbidden_name_and_a_computed_query() -> None:
    """Positive controls: the helpers above flag what they must."""
    source = (
        "QUERIES = (('O1', 'SELECT 1'), ('O2', 'SELECT ' + x))\n"
        "def oracle(c):\n"
        "    return audit_cli.trace_request(c)\n"
    )
    tree = ast.parse(source)
    nodes = _oracle_nodes(tree, {"QUERIES", "oracle"})
    assert len(nodes) == 2
    assert {"audit_cli", "trace_request"} <= set().union(*(_names(n) for n in nodes))
    table = next(n for n in nodes if isinstance(n, ast.Assign))
    assert isinstance(table.value, ast.Tuple)
    second = table.value.elts[1]
    assert isinstance(second, ast.Tuple)
    assert not isinstance(second.elts[1], ast.Constant)
