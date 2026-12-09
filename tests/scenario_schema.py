"""Schema of the hand-written end-to-end scenarios (tests/integration/scenarios/e2e.json).

Pure and DB-free: the unit suite validates the file (tests/unit/test_e2e_schema.py) and
the owner-run runner (tests/integration/test_e2e_scenarios.py) validates it again
before running anything. The expected values in the file are written by hand from the
specification (ADR-001/002, the demo policy); they are never produced by running code.

A scenario::

    {
      "id": "S01",                          # unique, S + two or more digits
      "description": "one line",
      "setup": {"order_total": 3000, "prior_refunds": [1000]},
      "steps": [ {"do": "request", ...}, ... ],
      "expect": {
        "states": {"r1": "SUCCEEDED"},      # every request the steps created, by ref
        "refunded_minor": 1000,             # the order's balance at the end (incl. prior)
        "events": ["action.requested", ...] # the tenant's audit event types after setup
      }
    }

Setup always builds: a fresh tenant with one in-scope EUR order of `order_total`, an
order of a customer outside the agent's scope, a second tenant with its own order and
reviewer, the reviewers `reviewer` (refund.create) and `reviewer_without_permission`
(no tool), their keys, and the prior refunds (each <= 5000, through T1/T3/T4; their
requests and events are not part of `expect`).

Placeholders in string values (or in `raw`): `$order`, `$out_of_scope_order`,
`$other_tenant_order`, `$unknown_order`.
"""

import re
from collections.abc import Mapping, Sequence
from typing import Any

from agentguard.domain.actions import ActionState
from agentguard.domain.audit import CATALOGUE

MIN_SCENARIOS = 35
MAX_PRIOR_REFUND = 5_000  # each one is an `allow` (no approval needed)
_ID = re.compile(r"S[0-9]{2,}")
_REF = re.compile(r"[a-z][a-z0-9_]{0,15}")
_KEY = re.compile(r"[A-Za-z0-9_-]{1,128}")

PLACEHOLDERS = ("$order", "$out_of_scope_order", "$other_tenant_order", "$unknown_order")
STATES = frozenset(s.value for s in ActionState)
REQUEST_AS = frozenset({"agent", "reviewer", "none"})
REVIEW_AS = frozenset({"reviewer", "reviewer_without_permission", "other_tenant_reviewer", "agent"})
EXECUTOR_MODES = frozenset({"ok", "timeout", "lost_response"})
BEFORE_T4 = frozenset({"expire_approval"})

# do -> (required keys, optional keys). "do" itself is implied.
STEPS: Mapping[str, tuple[frozenset[str], frozenset[str]]] = {
    "request": (
        frozenset({"ref", "status"}),
        frozenset(
            {
                "body",
                "raw",
                "key",
                "as",
                "executor",
                "state",
                "reason_code",
                "code",
                "result",
                "absent",
            }
        ),
    ),
    "get": (frozenset({"ref", "status"}), frozenset({"state"})),
    "approve": (
        frozenset({"ref", "status"}),
        frozenset({"as", "state", "reason_code", "code", "approval_status", "before_t4"}),
    ),
    "reject": (
        frozenset({"ref", "status"}),
        frozenset({"as", "state", "reason_code", "code", "approval_status"}),
    ),
    "list_approvals": (frozenset({"as", "status"}), frozenset({"count"})),
    "revoke_policy": (frozenset({"exit"}), frozenset()),
    "revoke_action": (frozenset({"ref", "exit"}), frozenset()),
    "reconcile": (frozenset({"exit"}), frozenset()),
    "expire_approval": (frozenset({"ref"}), frozenset()),
    "expire_grant": (frozenset({"ref"}), frozenset()),
    "tamper_policy": (frozenset(), frozenset()),
}
HTTP_STEPS = frozenset({"request", "get", "approve", "reject", "list_approvals"})


class ScenarioSchemaError(ValueError):
    pass


def _fail(where: str, message: str) -> ScenarioSchemaError:
    return ScenarioSchemaError(f"{where}: {message}")


def _is_int(value: object) -> bool:
    return type(value) is int


def _check_keys(
    where: str, item: Mapping[str, Any], required: set[str], optional: set[str]
) -> None:
    missing = required - item.keys()
    extra = item.keys() - required - optional
    if missing:
        raise _fail(where, f"missing {sorted(missing)}")
    if extra:
        raise _fail(where, f"unknown {sorted(extra)}")


def _check_setup(where: str, setup: object) -> None:
    if not isinstance(setup, dict):
        raise _fail(where, "setup must be an object")
    _check_keys(where, setup, {"order_total", "prior_refunds"}, set())
    total, prior = setup["order_total"], setup["prior_refunds"]
    if not _is_int(total) or total < 1:
        raise _fail(where, "order_total must be a positive integer")
    if not isinstance(prior, list) or not all(
        _is_int(a) and 1 <= a <= MAX_PRIOR_REFUND for a in prior
    ):
        raise _fail(where, f"prior_refunds must be integers in 1..{MAX_PRIOR_REFUND}")
    if sum(prior) > MAX_PRIOR_REFUND:
        # TASK-017 (M01): the thresholds compare the order's cumulative amount, so the
        # setup refunds are all `allow` only while their sum stays in the allow band.
        raise _fail(where, f"prior_refunds must sum to at most {MAX_PRIOR_REFUND}")
    if sum(prior) > total:
        raise _fail(where, "prior refunds exceed the order total")


def _check_status(where: str, step: Mapping[str, Any]) -> None:
    status = step["status"]
    if not _is_int(status) or not 200 <= status <= 599:
        raise _fail(where, "status must be an HTTP status code")
    if "state" in step and step["state"] not in STATES:
        raise _fail(where, f"unknown state {step['state']!r}")
    for name in ("reason_code", "code", "approval_status"):
        if name in step and not (isinstance(step[name], str) and step[name]):
            raise _fail(where, f"{name} must be a non-empty string")


def _check_request(where: str, step: Mapping[str, Any]) -> None:
    if ("body" in step) == ("raw" in step):
        raise _fail(where, "exactly one of body / raw")
    if "body" in step and not isinstance(step["body"], dict):
        raise _fail(where, "body must be an object")
    if "raw" in step and not isinstance(step["raw"], str):
        raise _fail(where, "raw must be a string")
    if "key" in step and step["key"] is not None and not _KEY.fullmatch(str(step["key"])):
        raise _fail(where, "key must be a valid Idempotency-Key or null")
    if step.get("as", "agent") not in REQUEST_AS:
        raise _fail(where, f"as must be one of {sorted(REQUEST_AS)}")
    if step.get("executor", "ok") not in EXECUTOR_MODES:
        raise _fail(where, f"executor must be one of {sorted(EXECUTOR_MODES)}")
    if "result" in step and step["result"] is not None and not isinstance(step["result"], dict):
        raise _fail(where, "result must be an object or null")
    absent = step.get("absent", [])
    if not isinstance(absent, list) or not all(isinstance(a, str) and a for a in absent):
        raise _fail(where, "absent must be a list of non-empty strings")


def _check_step(where: str, step: object, refs: set[str]) -> None:
    if not isinstance(step, dict) or step.get("do") not in STEPS:
        raise _fail(where, f"do must be one of {sorted(STEPS)}")
    required, optional = STEPS[step["do"]]
    _check_keys(where, step, set(required) | {"do"}, set(optional))
    if step["do"] in HTTP_STEPS:
        _check_status(where, step)
    if "exit" in step and step["exit"] not in (0, 1, 2, 3, 4):
        raise _fail(where, "exit must be a CLI exit code")
    if step["do"] in ("approve", "reject") and step.get("as", "reviewer") not in REVIEW_AS:
        raise _fail(where, f"as must be one of {sorted(REVIEW_AS)}")
    if step["do"] == "list_approvals" and step["as"] not in REVIEW_AS:
        raise _fail(where, f"as must be one of {sorted(REVIEW_AS)}")
    if "count" in step and (not _is_int(step["count"]) or step["count"] < 0):
        raise _fail(where, "count must be a non-negative integer")
    if "before_t4" in step and step["before_t4"] not in BEFORE_T4:
        raise _fail(where, f"before_t4 must be one of {sorted(BEFORE_T4)}")
    ref = step.get("ref")
    if step["do"] == "request":
        _check_request(where, step)
        if not isinstance(ref, str) or not _REF.fullmatch(ref):
            raise _fail(where, "ref must be a short lower-case name")
        if ref in refs:
            raise _fail(where, f"ref {ref!r} already used")
        refs.add(ref)
    elif ref is not None and ref not in refs:
        raise _fail(where, f"ref {ref!r} is not defined by an earlier request")


def _check_expect(where: str, expect: object, refs: set[str]) -> None:
    if not isinstance(expect, dict):
        raise _fail(where, "expect must be an object")
    _check_keys(where, expect, {"states", "refunded_minor", "events"}, set())
    states, refunded, events = expect["states"], expect["refunded_minor"], expect["events"]
    if not isinstance(states, dict) or not all(
        ref in refs and state in STATES for ref, state in states.items()
    ):
        raise _fail(where, "states must map defined refs to states")
    if not _is_int(refunded) or refunded < 0:
        raise _fail(where, "refunded_minor must be a non-negative integer")
    if not isinstance(events, list) or not all(e in CATALOGUE for e in events):
        raise _fail(where, "events must be catalogued event types")


def validate_scenarios(document: object) -> list[dict[str, Any]]:
    """Validate the whole file; return its scenarios. Raises ScenarioSchemaError."""
    if not isinstance(document, dict) or set(document) != {"scenarios"}:
        raise ScenarioSchemaError('the file must be {"scenarios": [...]}')
    scenarios = document["scenarios"]
    if not isinstance(scenarios, list) or len(scenarios) < MIN_SCENARIOS:
        raise ScenarioSchemaError(f"at least {MIN_SCENARIOS} scenarios are required")
    seen: set[str] = set()
    for index, scenario in enumerate(scenarios):
        where = f"scenario #{index}"
        if not isinstance(scenario, dict):
            raise _fail(where, "must be an object")
        _check_keys(where, scenario, {"id", "description", "setup", "steps", "expect"}, set())
        sid = scenario["id"]
        if not isinstance(sid, str) or not _ID.fullmatch(sid):
            raise _fail(where, "id must look like S01")
        if sid in seen:
            raise _fail(where, f"duplicate id {sid}")
        seen.add(sid)
        where = sid
        description = scenario["description"]
        if not isinstance(description, str) or not description.strip() or "\n" in description:
            raise _fail(where, "description must be one non-empty line")
        _check_setup(where, scenario["setup"])
        steps = scenario["steps"]
        if not isinstance(steps, list) or not steps:
            raise _fail(where, "steps must be a non-empty list")
        refs: set[str] = set()
        for number, step in enumerate(steps, start=1):
            _check_step(f"{sid} step {number}", step, refs)
        _check_expect(where, scenario["expect"], refs)
    return scenarios


def placeholders_in(value: object) -> set[str]:
    """Every placeholder a body / raw string uses (for coverage checks)."""
    found: set[str] = set()
    if isinstance(value, str):
        found.update(p for p in PLACEHOLDERS if p in value)
    elif isinstance(value, dict):
        for item in value.values():
            found |= placeholders_in(item)
    elif isinstance(value, Sequence) and not isinstance(value, bytes):
        for item in value:
            found |= placeholders_in(item)
    return found
