"""The integration SQL oracle stays independent of the code it checks (TASK-019, M03).

`tests/integration/invariants.py` holds two kinds of check: the chain check, which runs
the operator's verifier (`trace_request`), and the raw-SQL oracle (`oracle_violations`
and its queries), which must not reuse that code. This test parses the module (no
database needed) and fails if the oracle's function or its query table names the
verifier, the evidence check, the trace or the audit catalogue.
"""

import ast
from pathlib import Path

INVARIANTS = Path(__file__).resolve().parents[1] / "integration" / "invariants.py"
ORACLE_NAMES = {"oracle_violations", "_ORACLE_QUERIES"}
FORBIDDEN = {
    "verify_chain",
    "verify_request_evidence",
    "trace_request",
    "trace_correlation",
    "CATALOGUE",
    "audit_cli",
    "audit",
    "EventSpec",
    "validate_payload_values",
}


def _oracle_nodes(tree: ast.Module) -> list[ast.AST]:
    nodes: list[ast.AST] = []
    for node in tree.body:
        if isinstance(node, ast.FunctionDef) and node.name in ORACLE_NAMES:
            nodes.append(node)
        targets = (
            node.targets
            if isinstance(node, ast.Assign)
            else [node.target]
            if isinstance(node, ast.AnnAssign)
            else []
        )
        if any(isinstance(t, ast.Name) and t.id in ORACLE_NAMES for t in targets):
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


def test_the_oracle_exists_and_names_none_of_the_audited_code() -> None:
    tree = ast.parse(INVARIANTS.read_text(encoding="utf-8"), filename=str(INVARIANTS))
    nodes = _oracle_nodes(tree)
    assert {getattr(n, "name", None) for n in nodes} >= {"oracle_violations"}
    assert len(nodes) == len(ORACLE_NAMES)
    used = set().union(*(_names(n) for n in nodes))
    assert used & FORBIDDEN == set()


def test_the_oracle_queries_are_plain_sql_literals() -> None:
    tree = ast.parse(INVARIANTS.read_text(encoding="utf-8"), filename=str(INVARIANTS))
    [table] = [n for n in _oracle_nodes(tree) if not isinstance(n, ast.FunctionDef)]
    value = table.value if isinstance(table, ast.Assign | ast.AnnAssign) else None
    assert isinstance(value, ast.Tuple) and value.elts
    for entry in value.elts:
        assert isinstance(entry, ast.Tuple) and len(entry.elts) == 2
        for part in entry.elts:  # (message, sql): string literals, implicitly concatenated
            assert isinstance(part, ast.Constant) and isinstance(part.value, str)
