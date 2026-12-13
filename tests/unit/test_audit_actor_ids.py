"""The catalogue's service actor ids per event (TASK-019, M03).

Two independent checks:

1. a table written here by hand from the code paths (who writes which event), so a
   change to the catalogue alone fails;
2. the source: every module that emits a request event as a service names its actor id
   in a constant (`ACTOR_ID`, `SERVICE_ACTOR_ID` or a `("service", "<id>")` tuple); for
   each event it emits, that id must be allowed, and every allowed id must come from an
   emitting module.
"""

import ast
from pathlib import Path

import agentguard
from agentguard.domain.audit import CATALOGUE, ActorType, EventType
from agentguard.domain.revocation import OPERATOR_PATTERN

SRC = Path(agentguard.__file__).resolve().parent
CATALOGUE_MODULE = SRC / "domain" / "audit.py"

E = EventType

EXPECTED: dict[EventType, frozenset[str]] = {
    E.REQUESTED: frozenset(),  # the agent: actor id = the request's agent id
    E.APPROVAL_REQUESTED: frozenset({"gateway"}),  # T1
    E.APPROVED: frozenset(),  # the reviewer: actor id = payload reviewer_id
    E.REJECTED: frozenset(),
    E.APPROVAL_EXPIRED: frozenset({"gateway", "reconciler"}),  # T2, reconciler
    E.GRANT_ISSUED: frozenset({"gateway"}),  # T3
    E.EXECUTED: frozenset({"executor"}),  # T4
    E.READ_SERVED: frozenset({"gateway"}),  # R
    E.EXPIRED: frozenset({"gateway", "executor", "reconciler"}),  # T3, T4, reconciler
    E.REVOKED: frozenset({"gateway", "executor"}),  # T2/T3/R, T4 (+ operator-cli)
    E.FAILED: frozenset({"executor"}),
    E.INTEGRITY_ERROR: frozenset({"executor"}),
    E.OUTCOME_UNKNOWN: frozenset({"gateway"}),  # dispatcher
    E.EXECUTION_REFUSED: frozenset({"executor"}),
    E.CREDENTIAL_ISSUED: frozenset(),
    E.CREDENTIAL_REVOKED: frozenset(),
    E.POLICY_REVOKED: frozenset(),
    E.CONSOLE_ACCOUNT_CREATED: frozenset(),  # the operator's name (TASK-041)
    E.CONSOLE_ACCOUNT_DISABLED: frozenset(),
    E.CONSOLE_ACCOUNT_RESET: frozenset(),
}


def test_the_catalogue_names_the_expected_service_actor_ids() -> None:
    assert {EventType(t): spec.service_actors for t, spec in CATALOGUE.items()} == EXPECTED


def test_service_actor_ids_only_for_events_a_service_writes() -> None:
    for spec in CATALOGUE.values():
        has_service = ActorType.SERVICE in spec.actor_types
        assert bool(spec.service_actors) == has_service, spec.event_type


def test_the_revoke_cli_operator_pattern_is_the_one_the_verifier_uses() -> None:
    assert OPERATOR_PATTERN.fullmatch("alice") and OPERATOR_PATTERN.fullmatch("ops.bot-1")
    assert not OPERATOR_PATTERN.fullmatch("Alice Smith")


# --- derived from the source ---------------------------------------------------------------


def _str(node: ast.expr | None) -> str | None:
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


def _module_facts(path: Path) -> tuple[set[str], set[str]]:
    """(request event types the module names in `EVENT_*` constants, its service actor ids)."""
    events: set[str] = set()
    service_ids: set[str] = set()
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    for node in ast.walk(tree):
        if not isinstance(node, ast.Assign):
            continue
        for target in (t for t in node.targets if isinstance(t, ast.Name)):
            literal = _str(node.value)
            if target.id.startswith("EVENT_") and literal is not None:
                events.add(literal)
            if target.id in {"ACTOR_ID", "SERVICE_ACTOR_ID"} and literal is not None:
                service_ids.add(literal)
            if isinstance(node.value, ast.Tuple) and len(node.value.elts) == 2:
                first, second = (_str(e) for e in node.value.elts)
                if first == ActorType.SERVICE.value and second is not None:
                    service_ids.add(second)
    return events, service_ids


def _service_type(path: Path) -> bool:
    """Whether the module writes events as a service (its ACTOR_TYPE or a service tuple)."""
    source = path.read_text(encoding="utf-8")
    return '"service"' in source


def test_service_actor_ids_match_the_emitting_modules() -> None:
    derived: dict[str, set[str]] = {}
    for path in sorted(SRC.rglob("*.py")):
        if path == CATALOGUE_MODULE or not _service_type(path):
            continue
        events, service_ids = _module_facts(path)
        for event in events:
            spec = CATALOGUE.get(event)
            if spec is None or ActorType.SERVICE not in spec.actor_types:
                continue  # agent, reviewer or operator events of the same module
            derived.setdefault(event, set()).update(service_ids)
    catalogued = {t: set(s.service_actors) for t, s in CATALOGUE.items() if s.service_actors}
    assert derived == catalogued
